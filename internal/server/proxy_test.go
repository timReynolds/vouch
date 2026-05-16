package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/timreynolds/vouch/internal/audit"
	cachepkg "github.com/timreynolds/vouch/internal/cache"
	"github.com/timreynolds/vouch/internal/core"
	"github.com/timreynolds/vouch/internal/ecosystem"
	"github.com/timreynolds/vouch/internal/ecosystem/crates"
	"github.com/timreynolds/vouch/internal/ecosystem/maven"
	"github.com/timreynolds/vouch/internal/ecosystem/npm"
	"github.com/timreynolds/vouch/internal/ecosystem/pypi"
	"github.com/timreynolds/vouch/internal/ecosystem/rubygems"
	metricspkg "github.com/timreynolds/vouch/internal/metrics"
	"github.com/timreynolds/vouch/internal/policy"
	celpkg "github.com/timreynolds/vouch/internal/policy/cel"
	"github.com/timreynolds/vouch/internal/truststate"
	"github.com/timreynolds/vouch/internal/upstream"
	"github.com/timreynolds/vouch/internal/verify"
)

func TestProxyRewritesNPMMetadataAndServesVerifiedTarball(t *testing.T) {
	tarball := []byte("package tarball bytes")
	upstreamServer := npmUpstream(t, "left-pad", "1.0.0", time.Now().Add(-10*24*time.Hour), tarball)
	defer upstreamServer.Close()

	proxy := newTestNPMProxy(t, upstreamServer.URL, 7)

	metadataReq := httptest.NewRequest(http.MethodGet, "/npm/left-pad", nil)
	metadataResp := httptest.NewRecorder()
	proxy.ServeHTTP(metadataResp, metadataReq)
	if metadataResp.Code != http.StatusOK {
		t.Fatalf("metadata status = %d, body = %s", metadataResp.Code, metadataResp.Body.String())
	}
	if !strings.Contains(metadataResp.Body.String(), "http://proxy.test/npm/left-pad/-/left-pad-1.0.0.tgz") {
		t.Fatalf("metadata did not rewrite tarball URL: %s", metadataResp.Body.String())
	}

	tarballReq := httptest.NewRequest(http.MethodGet, "/npm/left-pad/-/left-pad-1.0.0.tgz", nil)
	tarballResp := httptest.NewRecorder()
	proxy.ServeHTTP(tarballResp, tarballReq)
	if tarballResp.Code != http.StatusOK {
		t.Fatalf("tarball status = %d, body = %s", tarballResp.Code, tarballResp.Body.String())
	}
	if string(tarballResp.Body.Bytes()) != string(tarball) {
		t.Fatalf("tarball body = %q", tarballResp.Body.String())
	}
}

// TestProxyClientIdentityFromHeader pins the new ClientIdentityHeader
// config: when set, the value of that header on the request is
// recorded as client_identity in the audit log. Without the config
// (or without the header on the request) client_identity falls back
// to "anonymous", matching what the README always promised.
func TestProxyClientIdentityFromHeader(t *testing.T) {
	tarball := []byte("tarball")
	upstreamServer := npmUpstream(t, "left-pad", "1.0.0", time.Now().Add(-30*24*time.Hour), tarball)
	defer upstreamServer.Close()

	recorder := &memoryRecorder{}
	proxy := newTestNPMProxyWithOptions(t, upstreamServer.URL, testProxyOptions{
		cooldownDays:         7,
		audit:                recorder,
		clientIdentityHeader: "X-Forwarded-User",
	})

	t.Run("header present", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/npm/left-pad", nil)
		req.Header.Set("X-Forwarded-User", "alice@example.com")
		proxy.ServeHTTP(httptest.NewRecorder(), req)

		entries := recorder.entries()
		last := entries[len(entries)-1]
		if last.ClientIdentity != "alice@example.com" {
			t.Fatalf("client_identity = %q, want %q", last.ClientIdentity, "alice@example.com")
		}
	})

	t.Run("header absent", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/npm/left-pad", nil)
		proxy.ServeHTTP(httptest.NewRecorder(), req)

		entries := recorder.entries()
		last := entries[len(entries)-1]
		if last.ClientIdentity != "anonymous" {
			t.Fatalf("client_identity = %q, want %q (no header)", last.ClientIdentity, "anonymous")
		}
	})

	t.Run("control chars stripped, value bounded", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/npm/left-pad", nil)
		req.Header.Set("X-Forwarded-User", "alice\x00\n"+strings.Repeat("a", 1000))
		proxy.ServeHTTP(httptest.NewRecorder(), req)

		entries := recorder.entries()
		last := entries[len(entries)-1]
		if strings.ContainsRune(last.ClientIdentity, 0x00) || strings.ContainsRune(last.ClientIdentity, '\n') {
			t.Fatalf("client_identity contains control chars: %q", last.ClientIdentity)
		}
		if len(last.ClientIdentity) > 256 {
			t.Fatalf("client_identity length = %d, want <= 256", len(last.ClientIdentity))
		}
		if !strings.HasPrefix(last.ClientIdentity, "alice") {
			t.Fatalf("client_identity = %q, expected to start with 'alice'", last.ClientIdentity)
		}
	})

	t.Run("multi-byte UTF-8 doesn't overshoot byte cap", func(t *testing.T) {
		// An emoji is 4 UTF-8 bytes. With the previous "b.Len() >= maxLen"
		// check (cap was 256), a sequence that put b.Len() at 253-255
		// could then admit a 4-byte rune and overshoot the cap to 259.
		// The fix uses utf8.RuneLen(r) to look ahead so the byte cap is
		// exact. This input is 1000 ASCII chars (each 1 byte) interleaved
		// with 100 emoji (4 bytes each) — way past the cap — and the
		// truncated output must be <= 256 bytes AT ALL TIMES.
		var sb strings.Builder
		for i := 0; i < 100; i++ {
			sb.WriteString("xxxxxxxxxx")
			sb.WriteRune('🔥') // 4-byte UTF-8
		}
		req := httptest.NewRequest(http.MethodGet, "/npm/left-pad", nil)
		req.Header.Set("X-Forwarded-User", sb.String())
		proxy.ServeHTTP(httptest.NewRecorder(), req)

		entries := recorder.entries()
		last := entries[len(entries)-1]
		if len(last.ClientIdentity) > 256 {
			t.Fatalf("client_identity length = %d, want <= 256 (emoji must not push over the cap)", len(last.ClientIdentity))
		}
		// Output must remain valid UTF-8 (no partial rune at the end).
		if !utf8.ValidString(last.ClientIdentity) {
			t.Fatalf("client_identity is not valid UTF-8: %q", last.ClientIdentity)
		}
	})
}

// TestProxyDoesNotLeakUpstreamErrorBody pins the contract that when an
// upstream returns a non-2xx for a metadata request, vouch re-emits the
// failure using the adapter's own error format instead of passing the
// upstream body through verbatim. Without this, requests for nonexistent
// crates would leak the underlying S3 NoSuchKey XML payload that
// index.crates.io returns, exposing backend storage details and giving
// each ecosystem an inconsistent error shape.
func TestProxyDoesNotLeakUpstreamErrorBody(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`<?xml version="1.0"?><Error><Code>NoSuchKey</Code><Message>The specified key does not exist.</Message></Error>`))
	}))
	defer upstream.Close()

	proxy := newTestNPMProxy(t, upstream.URL, 7)

	req := httptest.NewRequest(http.MethodGet, "/npm/this-does-not-exist", nil)
	resp := httptest.NewRecorder()
	proxy.ServeHTTP(resp, req)

	if resp.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body = %s", resp.Code, resp.Body.String())
	}
	body := resp.Body.String()
	if strings.Contains(body, "NoSuchKey") || strings.Contains(body, "<Error>") {
		t.Fatalf("response leaked upstream XML body: %s", body)
	}
	// npm's SerializeError emits JSON. Confirm the body parses cleanly
	// and carries vouch's "upstream not found" reason.
	var got map[string]string
	if err := json.Unmarshal(resp.Body.Bytes(), &got); err != nil {
		t.Fatalf("response is not JSON (%v): %s", err, body)
	}
	if got["reason"] != "upstream not found" {
		t.Fatalf("reason = %q, want %q", got["reason"], "upstream not found")
	}
}

// TestProxyDoesNotLeakUpstreamErrorBodyOnBlobFallthrough pins the
// same upstream-error contract for the blob / other fallthrough path
// the metadata switch case already enforces. A 404 from upstream on a
// blob (or on a kind=other request like a PEP 740 provenance fetch
// that the upstream doesn't have) used to forward the upstream HTML
// 404 page verbatim because the kind != metadata branches reached
// SerializeResponse with the raw artifact still attached.
func TestProxyDoesNotLeakUpstreamErrorBodyOnBlobFallthrough(t *testing.T) {
	// Upstream serves a valid packument with one version, but returns a
	// leaky HTML 404 for the tarball.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".tgz") {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`<html><body>404 :: leaked upstream HTML body</body></html>`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{
			"name": "left-pad",
			"time": {"1.0.0": "2020-01-01T00:00:00.000Z"},
			"versions": {
				"1.0.0": {
					"dist": {
						"tarball": "%s/left-pad/-/left-pad-1.0.0.tgz",
						"integrity": "sha512-AAAA"
					}
				}
			}
		}`, r.Host)
	}))
	defer upstream.Close()

	proxy := newTestNPMProxy(t, upstream.URL, 7)

	req := httptest.NewRequest(http.MethodGet, "/npm/left-pad/-/left-pad-1.0.0.tgz", nil)
	resp := httptest.NewRecorder()
	proxy.ServeHTTP(resp, req)

	if resp.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body = %s", resp.Code, resp.Body.String())
	}
	if strings.Contains(resp.Body.String(), "leaked upstream HTML body") || strings.Contains(resp.Body.String(), "<html>") {
		t.Fatalf("response leaked upstream HTML: %s", resp.Body.String())
	}
}

// TestProxyMethodNotAllowedSetsAllowHeader pins the RFC 7231 §6.5.5
// requirement that 405 responses include an Allow header listing the
// methods the resource does support. Without it some CDNs and HTTP
// clients treat the response as malformed.
func TestProxyMethodNotAllowedSetsAllowHeader(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("{}"))
	}))
	defer upstream.Close()
	proxy := newTestNPMProxy(t, upstream.URL, 7)

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodOptions} {
		req := httptest.NewRequest(method, "/npm/left-pad", nil)
		resp := httptest.NewRecorder()
		proxy.ServeHTTP(resp, req)
		if resp.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s status = %d, want 405", method, resp.Code)
		}
		got := resp.Header().Get("Allow")
		if got != "GET, HEAD" {
			t.Fatalf("%s Allow = %q, want %q", method, got, "GET, HEAD")
		}
	}
}

func TestProxyMetricsCountsRequests(t *testing.T) {
	tarball := []byte("package tarball bytes")
	upstreamServer := npmUpstream(t, "left-pad", "1.0.0", time.Now().Add(-10*24*time.Hour), tarball)
	defer upstreamServer.Close()

	registry := prometheus.NewRegistry()
	appMetrics, err := metricspkg.New(registry)
	if err != nil {
		t.Fatal(err)
	}
	proxy := newTestNPMProxyWithOptions(t, upstreamServer.URL, testProxyOptions{
		cooldownDays: 7,
		metrics:      appMetrics,
	})

	req := httptest.NewRequest(http.MethodGet, "/npm/left-pad", nil)
	resp := httptest.NewRecorder()
	proxy.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", resp.Code, resp.Body.String())
	}

	got := counterValue(t, registry, "vouch_requests_total", map[string]string{
		"ecosystem":   "npm",
		"kind":        string(core.RequestKindMetadata),
		"method":      http.MethodGet,
		"status_code": "200",
	})
	if got != 1 {
		t.Fatalf("request counter = %v, want 1", got)
	}
}

func TestProxyRewritesPyPIMetadataAndServesVerifiedDistribution(t *testing.T) {
	distribution := []byte("wheel bytes")
	upstreamServer, upstreamState := pypiUpstreamWithState(t, "sample-project", "1.0.0", time.Now().Add(-10*24*time.Hour), distribution, nil)
	defer upstreamServer.Close()

	proxy := newTestPyPIProxy(t, upstreamServer.URL, 7)

	metadataReq := httptest.NewRequest(http.MethodGet, "/pypi/sample-project/json", nil)
	metadataResp := httptest.NewRecorder()
	proxy.ServeHTTP(metadataResp, metadataReq)
	if metadataResp.Code != http.StatusOK {
		t.Fatalf("metadata status = %d, body = %s", metadataResp.Code, metadataResp.Body.String())
	}
	if strings.Contains(metadataResp.Body.String(), "/npm/") {
		t.Fatalf("PyPI metadata included npm path: %s", metadataResp.Body.String())
	}

	var metadata struct {
		URLs []pypi.ReleaseFile `json:"urls"`
	}
	if err := json.Unmarshal(metadataResp.Body.Bytes(), &metadata); err != nil {
		t.Fatal(err)
	}
	if len(metadata.URLs) != 1 {
		t.Fatalf("metadata urls = %d, want 1", len(metadata.URLs))
	}
	wantURLPrefix := "http://proxy.test/pypi/sample-project/1.0.0/files/_external/http/"
	if !strings.HasPrefix(metadata.URLs[0].URL, wantURLPrefix) {
		t.Fatalf("distribution URL = %q, want prefix %q", metadata.URLs[0].URL, wantURLPrefix)
	}

	distributionReq := httptest.NewRequest(http.MethodGet, metadata.URLs[0].URL, nil)
	distributionResp := httptest.NewRecorder()
	proxy.ServeHTTP(distributionResp, distributionReq)
	if distributionResp.Code != http.StatusOK {
		t.Fatalf("distribution status = %d, body = %s", distributionResp.Code, distributionResp.Body.String())
	}
	if string(distributionResp.Body.Bytes()) != string(distribution) {
		t.Fatalf("distribution body = %q", distributionResp.Body.String())
	}
	if got := upstreamState.distributionRequests(); got != 1 {
		t.Fatalf("distribution upstream requests = %d, want 1", got)
	}
}

func TestProxyRequiredPyPIProvenanceUsesGenericVerifier(t *testing.T) {
	distribution := []byte("wheel bytes")
	upstreamServer, upstreamState := pypiUpstreamWithState(t, "sample-project", "1.0.0", time.Now().Add(-10*24*time.Hour), distribution, nil)
	defer upstreamServer.Close()

	recorder := &memoryRecorder{}
	provenanceVerifier := &stubProvenanceVerifier{
		result: core.VerificationResult{
			Provenance:     core.VerificationOK,
			SignerIdentity: "https://github.com/pypa/sampleproject/.github/workflows/release.yml@refs/heads/main",
			SubjectDigest:  "sha256:test",
		},
	}
	proxy := newTestPyPIProxyWithOptions(t, upstreamServer.URL, testProxyOptions{
		cooldownDays:      7,
		audit:             recorder,
		requireProvenance: true,
		provenance:        provenanceVerifier,
	})

	req := httptest.NewRequest(http.MethodGet, "/pypi/sample-project/1.0.0/files/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl", nil)
	resp := httptest.NewRecorder()
	proxy.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", resp.Code, resp.Body.String())
	}
	if string(resp.Body.Bytes()) != string(distribution) {
		t.Fatalf("distribution body = %q", resp.Body.String())
	}
	if got := upstreamState.distributionRequests(); got != 1 {
		t.Fatalf("distribution upstream requests = %d, want 1", got)
	}
	if got := provenanceVerifier.callCount(); got != 1 {
		t.Fatalf("provenance calls = %d, want 1", got)
	}

	entries := recorder.entries()
	if len(entries) != 1 {
		t.Fatalf("audit entries = %d, want 1", len(entries))
	}
	if entries[0].Verification.Hash != core.VerificationOK {
		t.Fatalf("hash status = %q, want %q", entries[0].Verification.Hash, core.VerificationOK)
	}
	if entries[0].Verification.Provenance != core.VerificationOK {
		t.Fatalf("provenance status = %q, want %q", entries[0].Verification.Provenance, core.VerificationOK)
	}
	if entries[0].PolicyReason != policy.ReasonVerificationSatisfied {
		t.Fatalf("policy reason = %q, want %q", entries[0].PolicyReason, policy.ReasonVerificationSatisfied)
	}
}

func TestProxyRewritesPyPISimpleMetadataAndServesVerifiedDistribution(t *testing.T) {
	distribution := []byte("wheel bytes")
	upstreamServer, upstreamState := pypiUpstreamWithState(t, "sample-project", "1.0.0", time.Now().Add(-10*24*time.Hour), distribution, nil)
	defer upstreamServer.Close()

	proxy := newTestPyPIProxy(t, upstreamServer.URL, 7)

	metadataReq := httptest.NewRequest(http.MethodGet, "/pypi/simple/sample-project/", nil)
	metadataResp := httptest.NewRecorder()
	proxy.ServeHTTP(metadataResp, metadataReq)
	if metadataResp.Code != http.StatusOK {
		t.Fatalf("simple metadata status = %d, body = %s", metadataResp.Code, metadataResp.Body.String())
	}
	href := firstHref(t, metadataResp.Body.String())
	wantPrefix := "http://proxy.test/pypi/sample-project/1.0.0/files/_external/http/"
	if !strings.HasPrefix(href, wantPrefix) {
		t.Fatalf("simple distribution URL = %q, want prefix %q", href, wantPrefix)
	}
	if !strings.Contains(href, "#sha256="+pypiSHA256(distribution)) {
		t.Fatalf("simple distribution URL lost hash fragment: %q", href)
	}

	distributionReq := httptest.NewRequest(http.MethodGet, strings.TrimSuffix(href, "#sha256="+pypiSHA256(distribution)), nil)
	distributionResp := httptest.NewRecorder()
	proxy.ServeHTTP(distributionResp, distributionReq)
	if distributionResp.Code != http.StatusOK {
		t.Fatalf("distribution status = %d, body = %s", distributionResp.Code, distributionResp.Body.String())
	}
	if string(distributionResp.Body.Bytes()) != string(distribution) {
		t.Fatalf("distribution body = %q", distributionResp.Body.String())
	}
	if got := upstreamState.distributionRequests(); got != 1 {
		t.Fatalf("distribution upstream requests = %d, want 1", got)
	}
}

func TestProxyCachesPyPIDistributionThroughSharedLifecycle(t *testing.T) {
	distribution := []byte("wheel bytes")
	upstreamServer, upstreamState := pypiUpstreamWithState(t, "sample-project", "1.0.0", time.Now().Add(-10*24*time.Hour), distribution, nil)
	defer upstreamServer.Close()

	cacheStore, err := cachepkg.NewFilesystemStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	recorder := &memoryRecorder{}
	provenanceVerifier := &stubProvenanceVerifier{
		result: core.VerificationResult{
			Provenance:     core.VerificationOK,
			SignerIdentity: "https://github.com/pypa/sampleproject/.github/workflows/release.yml@refs/heads/main",
			SubjectDigest:  "sha256:test",
		},
	}
	proxy := newTestPyPIProxyWithOptions(t, upstreamServer.URL, testProxyOptions{
		cooldownDays:      7,
		cache:             cacheStore,
		audit:             recorder,
		metadataTTL:       time.Hour,
		requireProvenance: true,
		provenance:        provenanceVerifier,
	})

	distributionPath := "/pypi/sample-project/1.0.0/files/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl"
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, distributionPath, nil)
		resp := httptest.NewRecorder()
		proxy.ServeHTTP(resp, req)
		if resp.Code != http.StatusOK {
			t.Fatalf("distribution request %d status = %d, body = %s", i+1, resp.Code, resp.Body.String())
		}
		if string(resp.Body.Bytes()) != string(distribution) {
			t.Fatalf("distribution request %d body = %q", i+1, resp.Body.String())
		}
	}

	if got := upstreamState.metadataRequests(); got != 1 {
		t.Fatalf("metadata upstream requests = %d, want 1", got)
	}
	if got := upstreamState.distributionRequests(); got != 1 {
		t.Fatalf("distribution upstream requests = %d, want 1", got)
	}
	entries := recorder.entries()
	if len(entries) != 2 {
		t.Fatalf("audit entries = %d, want 2", len(entries))
	}
	if entries[0].Ecosystem != "pypi" || entries[1].Ecosystem != "pypi" {
		t.Fatalf("audit ecosystems = %q, %q; want pypi", entries[0].Ecosystem, entries[1].Ecosystem)
	}
	if entries[0].CacheOutcome != core.CacheOutcomeMiss {
		t.Fatalf("first cache outcome = %q, want %q", entries[0].CacheOutcome, core.CacheOutcomeMiss)
	}
	if entries[1].CacheOutcome != core.CacheOutcomeHitCold {
		t.Fatalf("second cache outcome = %q, want %q", entries[1].CacheOutcome, core.CacheOutcomeHitCold)
	}
	if entries[0].PolicyReason != policy.ReasonVerificationSatisfied || entries[1].PolicyReason != policy.ReasonVerificationSatisfied {
		t.Fatalf("policy reasons = %q, %q; want %q", entries[0].PolicyReason, entries[1].PolicyReason, policy.ReasonVerificationSatisfied)
	}
	if entries[0].Verification.Hash != core.VerificationOK || entries[1].Verification.Hash != core.VerificationOK {
		t.Fatalf("verification hashes = %q, %q; want %q", entries[0].Verification.Hash, entries[1].Verification.Hash, core.VerificationOK)
	}
	if entries[0].Verification.Provenance != core.VerificationOK || entries[1].Verification.Provenance != core.VerificationOK {
		t.Fatalf("provenance statuses = %q, %q; want %q", entries[0].Verification.Provenance, entries[1].Verification.Provenance, core.VerificationOK)
	}
	if entries[0].NativeDigest != pypiNativeDigest(distribution) || entries[1].NativeDigest != pypiNativeDigest(distribution) {
		t.Fatalf("native digests = %q, %q; want %q", entries[0].NativeDigest, entries[1].NativeDigest, pypiNativeDigest(distribution))
	}
}

func TestProxyServesPEP658CoreMetadataWithHashCheck(t *testing.T) {
	distribution := []byte("wheel bytes")
	upstreamServer, upstreamState := pypiUpstreamWithState(t, "sample-project", "1.0.0", time.Now().Add(-30*24*time.Hour), distribution, nil)
	defer upstreamServer.Close()

	proxy := newTestPyPIProxy(t, upstreamServer.URL, 7)

	metadataReq := httptest.NewRequest(http.MethodGet, "/pypi/sample-project/1.0.0/files/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl.metadata", nil)
	metadataResp := httptest.NewRecorder()
	proxy.ServeHTTP(metadataResp, metadataReq)
	if metadataResp.Code != http.StatusOK {
		t.Fatalf("core-metadata status = %d, body = %s", metadataResp.Code, metadataResp.Body.String())
	}
	want := upstreamState.coreMetadataBytes()
	if !bytes.Equal(metadataResp.Body.Bytes(), want) {
		t.Fatalf("core-metadata body = %q, want %q", metadataResp.Body.Bytes(), want)
	}
	if got := upstreamState.coreMetadataRequests(); got != 1 {
		t.Fatalf("core-metadata upstream fetches = %d, want 1", got)
	}

	// The proxy should have asked PyPI's simple index in JSON form so it
	// could read the core-metadata hash advertised there.
	gotJSON := false
	for _, accept := range upstreamState.simpleIndexAccepts() {
		if strings.Contains(accept, "application/vnd.pypi.simple.v1+json") {
			gotJSON = true
			break
		}
	}
	if !gotJSON {
		t.Fatalf("expected proxy to negotiate JSON simple index, got accepts: %v", upstreamState.simpleIndexAccepts())
	}
}

func TestProxyDeniesPEP658CoreMetadataOnHashMismatch(t *testing.T) {
	// digestBytes diverges from the served body so the proxy hashes a
	// different value than the registry advertised, exercising the
	// downstream verification path.
	distribution := []byte("wheel bytes")
	upstreamServer, upstreamState := pypiUpstreamWithState(t, "sample-project", "1.0.0", time.Now().Add(-30*24*time.Hour), distribution, nil)
	defer upstreamServer.Close()
	// Mutate the served .metadata body so its sha256 won't match what
	// the simple index advertised (the index reports the hash of
	// state.coreMetadataBytes(); we overwrite the served bytes after
	// the test server is built).
	upstreamState.mu.Lock()
	upstreamState.coreMetadata = []byte("Metadata-Version: 2.1\nName: tampered\n")
	upstreamState.mu.Unlock()
	// Force the advertised hash to stay the SAME as the original
	// (untampered) bytes by capturing it now via a fresh upstreamState
	// snapshot — actually we want the hash *mismatch*, so leave the
	// advertised hash as-is (computed when the request lands) and
	// instead serve unrelated bytes. Reset the served body via a
	// second mutation that diverges from the originally-hashed
	// metadata body the simple index handler computes on the fly. We
	// achieve this by serving a body and advertising a different one.

	// Implementation note: the upstream handler computes the
	// advertised core-metadata hash from coreMetadataBytes() at serve
	// time. To produce a mismatch we instead override the served
	// .metadata bytes through a custom hijack of the existing handler;
	// the cleanest way is to wrap the handler. Done inline below.
	_ = upstreamState

	// Wrap the existing handler to serve poisoned bytes for the
	// .metadata sidecar while letting everything else pass through.
	originalHandler := upstreamServer.Config.Handler
	upstreamServer.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".metadata") {
			_, _ = w.Write([]byte("poisoned metadata bytes"))
			return
		}
		originalHandler.ServeHTTP(w, r)
	})

	proxy := newTestPyPIProxy(t, upstreamServer.URL, 7)

	metadataReq := httptest.NewRequest(http.MethodGet, "/pypi/sample-project/1.0.0/files/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl.metadata", nil)
	metadataResp := httptest.NewRecorder()
	proxy.ServeHTTP(metadataResp, metadataReq)
	if metadataResp.Code != http.StatusBadGateway && metadataResp.Code != http.StatusForbidden {
		t.Fatalf("hash mismatch should yield 502 or 403, got %d: %s", metadataResp.Code, metadataResp.Body.String())
	}
}

func TestProxyPreFetchPolicyDeniesTarballInsideCooldown(t *testing.T) {
	tarball := []byte("package tarball bytes")
	upstreamServer, upstreamState := npmUpstreamWithState(t, "left-pad", "1.0.0", time.Now().Add(-1*time.Hour), tarball, nil)
	defer upstreamServer.Close()

	recorder := &memoryRecorder{}
	proxy := newTestNPMProxyWithOptions(t, upstreamServer.URL, testProxyOptions{
		cooldownDays: 7,
		audit:        recorder,
	})

	req := httptest.NewRequest(http.MethodGet, "/npm/left-pad/-/left-pad-1.0.0.tgz", nil)
	resp := httptest.NewRecorder()
	proxy.ServeHTTP(resp, req)
	if resp.Code != http.StatusForbidden {
		t.Fatalf("status = %d, body = %s", resp.Code, resp.Body.String())
	}
	if !strings.Contains(resp.Body.String(), policy.ReasonCooldownActive) {
		t.Fatalf("response missing cooldown reason: %s", resp.Body.String())
	}
	if got := upstreamState.tarballRequests(); got != 0 {
		t.Fatalf("tarball upstream requests = %d, want 0", got)
	}
	entries := recorder.entries()
	if len(entries) != 1 {
		t.Fatalf("audit entries = %d, want 1", len(entries))
	}
	if entries[0].PolicyDecision != core.PolicyDeny {
		t.Fatalf("pre-fetch policy decision = %q, want %q", entries[0].PolicyDecision, core.PolicyDeny)
	}
	if entries[0].PolicyReason != policy.ReasonCooldownActive {
		t.Fatalf("pre-fetch policy reason = %q, want %q", entries[0].PolicyReason, policy.ReasonCooldownActive)
	}
	// The cooldown deny carries Retry-After (signaling the requesting
	// client) AND Cache-Control: public, max-age=<same> (signaling
	// every intermediate cache between vouch and the client). Without
	// the latter, browsers / CDN edges / corporate proxies could re-serve
	// the 403 long after upstream has aged the version out of cooldown.
	retryAfter := resp.Header().Get("Retry-After")
	if retryAfter == "" {
		t.Fatal("Retry-After missing")
	}
	cacheControl := resp.Header().Get("Cache-Control")
	want := "public, max-age=" + retryAfter
	if cacheControl != want {
		t.Fatalf("Cache-Control = %q, want %q (aligned with Retry-After)", cacheControl, want)
	}
}

func TestProxyCachesNPMMetadataWithTTL(t *testing.T) {
	tarball := []byte("package tarball bytes")
	upstreamServer, upstreamState := npmUpstreamWithState(t, "left-pad", "1.0.0", time.Now().Add(-10*24*time.Hour), tarball, nil)
	defer upstreamServer.Close()

	cacheStore, err := cachepkg.NewFilesystemStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	recorder := &memoryRecorder{}
	proxy := newTestNPMProxyWithOptions(t, upstreamServer.URL, testProxyOptions{
		cooldownDays: 7,
		cache:        cacheStore,
		audit:        recorder,
		metadataTTL:  time.Minute,
	}).(*Proxy)
	now := time.Date(2026, 5, 14, 12, 0, 0, 0, time.UTC)
	proxy.now = func() time.Time { return now }

	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "/npm/left-pad", nil)
		resp := httptest.NewRecorder()
		proxy.ServeHTTP(resp, req)
		if resp.Code != http.StatusOK {
			t.Fatalf("metadata request %d status = %d, body = %s", i+1, resp.Code, resp.Body.String())
		}
		now = now.Add(30 * time.Second)
	}
	now = now.Add(2 * time.Minute)
	req := httptest.NewRequest(http.MethodGet, "/npm/left-pad", nil)
	resp := httptest.NewRecorder()
	proxy.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("metadata request after TTL status = %d, body = %s", resp.Code, resp.Body.String())
	}

	if got := upstreamState.metadataRequests(); got != 2 {
		t.Fatalf("metadata upstream requests = %d, want 2", got)
	}
	entries := recorder.entries()
	if len(entries) != 3 {
		t.Fatalf("audit entries = %d, want 3", len(entries))
	}
	if entries[0].CacheOutcome != core.CacheOutcomeMiss {
		t.Fatalf("first cache outcome = %q, want %q", entries[0].CacheOutcome, core.CacheOutcomeMiss)
	}
	if entries[1].CacheOutcome != core.CacheOutcomeHitCold {
		t.Fatalf("second cache outcome = %q, want %q", entries[1].CacheOutcome, core.CacheOutcomeHitCold)
	}
	if entries[2].CacheOutcome != core.CacheOutcomeMiss {
		t.Fatalf("expired cache outcome = %q, want %q", entries[2].CacheOutcome, core.CacheOutcomeMiss)
	}
}

func TestProxyCacheHitRunsPostFetchPolicy(t *testing.T) {
	tarball := []byte("package tarball bytes")
	upstreamServer, upstreamState := npmUpstreamWithState(t, "left-pad", "1.0.0", time.Now().Add(-10*24*time.Hour), tarball, nil)
	defer upstreamServer.Close()

	cacheStore, err := cachepkg.NewFilesystemStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	recorder := &memoryRecorder{}
	proxy := newTestNPMProxyWithOptions(t, upstreamServer.URL, testProxyOptions{
		cooldownDays: 7,
		cache:        cacheStore,
		audit:        recorder,
		metadataTTL:  time.Hour,
	})

	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "/npm/left-pad/-/left-pad-1.0.0.tgz", nil)
		resp := httptest.NewRecorder()
		proxy.ServeHTTP(resp, req)
		if resp.Code != http.StatusOK {
			t.Fatalf("tarball request %d status = %d, body = %s", i+1, resp.Code, resp.Body.String())
		}
		if string(resp.Body.Bytes()) != string(tarball) {
			t.Fatalf("tarball request %d body = %q", i+1, resp.Body.String())
		}
	}

	if got := upstreamState.tarballRequests(); got != 1 {
		t.Fatalf("tarball upstream requests = %d, want 1", got)
	}
	entries := recorder.entries()
	if len(entries) != 2 {
		t.Fatalf("audit entries = %d, want 2", len(entries))
	}
	if entries[0].CacheOutcome != core.CacheOutcomeMiss {
		t.Fatalf("first cache outcome = %q, want %q", entries[0].CacheOutcome, core.CacheOutcomeMiss)
	}
	if entries[1].CacheOutcome != core.CacheOutcomeHitCold {
		t.Fatalf("second cache outcome = %q, want %q", entries[1].CacheOutcome, core.CacheOutcomeHitCold)
	}
	if entries[0].PolicyReason != policy.ReasonVerificationSatisfied {
		t.Fatalf("first policy reason = %q, want %q", entries[0].PolicyReason, policy.ReasonVerificationSatisfied)
	}
	if entries[1].PolicyReason != policy.ReasonVerificationSatisfied {
		t.Fatalf("cache hit policy reason = %q, want %q", entries[1].PolicyReason, policy.ReasonVerificationSatisfied)
	}
	if entries[1].Verification.Hash != core.VerificationOK {
		t.Fatalf("cache hit verification hash = %q, want %q", entries[1].Verification.Hash, core.VerificationOK)
	}
}

func TestProxyDoesNotCacheDeniedTarball(t *testing.T) {
	tarball := []byte("package tarball bytes")
	upstreamServer, upstreamState := npmUpstreamWithState(t, "left-pad", "1.0.0", time.Now().Add(-1*time.Hour), tarball, nil)
	defer upstreamServer.Close()

	cacheStore, err := cachepkg.NewFilesystemStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	recorder := &memoryRecorder{}
	proxy := newTestNPMProxyWithOptions(t, upstreamServer.URL, testProxyOptions{
		cooldownDays: 7,
		cache:        cacheStore,
		audit:        recorder,
		metadataTTL:  time.Hour,
	})

	req := httptest.NewRequest(http.MethodGet, "/npm/left-pad/-/left-pad-1.0.0.tgz", nil)
	resp := httptest.NewRecorder()
	proxy.ServeHTTP(resp, req)
	if resp.Code != http.StatusForbidden {
		t.Fatalf("status = %d, body = %s", resp.Code, resp.Body.String())
	}
	if got := upstreamState.tarballRequests(); got != 0 {
		t.Fatalf("tarball upstream requests = %d, want 0", got)
	}

	cached, ok, err := cacheStore.GetBlob(req.Context(), cachedTarballRequest(), integrity(tarball))
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatalf("denied tarball was cached: sha256=%s", cached.SHA256)
	}
	entries := recorder.entries()
	if len(entries) != 1 {
		t.Fatalf("audit entries = %d, want 1", len(entries))
	}
	if entries[0].CacheOutcome != core.CacheOutcomeBypass {
		t.Fatalf("denied cache outcome = %q, want %q", entries[0].CacheOutcome, core.CacheOutcomeBypass)
	}
}

func TestProxyPostFetchPolicyDeniesFailedVerificationTarball(t *testing.T) {
	goodTarball := []byte("package tarball bytes")
	badTarball := []byte("tampered package tarball bytes")
	upstreamServer, upstreamState := npmUpstreamWithState(t, "left-pad", "1.0.0", time.Now().Add(-10*24*time.Hour), badTarball, goodTarball)
	defer upstreamServer.Close()

	cacheStore, err := cachepkg.NewFilesystemStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	recorder := &memoryRecorder{}
	proxy := newTestNPMProxyWithOptions(t, upstreamServer.URL, testProxyOptions{
		cooldownDays: 7,
		cache:        cacheStore,
		audit:        recorder,
		metadataTTL:  time.Hour,
	})

	req := httptest.NewRequest(http.MethodGet, "/npm/left-pad/-/left-pad-1.0.0.tgz", nil)
	resp := httptest.NewRecorder()
	proxy.ServeHTTP(resp, req)
	if resp.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, body = %s", resp.Code, resp.Body.String())
	}

	cached, ok, err := cacheStore.GetBlob(req.Context(), cachedTarballRequest(), integrity(goodTarball))
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatalf("failed-verification tarball was cached: sha256=%s", cached.SHA256)
	}
	if got := upstreamState.tarballRequests(); got != 1 {
		t.Fatalf("tarball upstream requests = %d, want 1", got)
	}
	entries := recorder.entries()
	if len(entries) != 1 {
		t.Fatalf("audit entries = %d, want 1", len(entries))
	}
	if entries[0].CacheOutcome != core.CacheOutcomeMiss {
		t.Fatalf("failed verification cache outcome = %q, want %q", entries[0].CacheOutcome, core.CacheOutcomeMiss)
	}
	if entries[0].PolicyDecision != core.PolicyDeny {
		t.Fatalf("post-fetch policy decision = %q, want %q", entries[0].PolicyDecision, core.PolicyDeny)
	}
	if !strings.Contains(entries[0].PolicyReason, "integrity mismatch") {
		t.Fatalf("post-fetch policy reason = %q, want verification failure reason", entries[0].PolicyReason)
	}
	if entries[0].Verification.Hash != core.VerificationInvalid {
		t.Fatalf("post-fetch verification hash = %q, want %q", entries[0].Verification.Hash, core.VerificationInvalid)
	}
}

func TestProxyRequiredProvenanceDeniesMissingAttestationAndDoesNotCache(t *testing.T) {
	tarball := []byte("package tarball bytes")
	upstreamServer, upstreamState := npmUpstreamWithState(t, "left-pad", "1.0.0", time.Now().Add(-10*24*time.Hour), tarball, nil)
	defer upstreamServer.Close()

	cacheStore, err := cachepkg.NewFilesystemStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	recorder := &memoryRecorder{}
	provenanceVerifier := &stubProvenanceVerifier{
		result: core.VerificationResult{
			Provenance:    core.VerificationMissing,
			FailureReason: "npm registry did not provide provenance attestations",
		},
	}
	proxy := newTestNPMProxyWithOptions(t, upstreamServer.URL, testProxyOptions{
		cooldownDays:      7,
		cache:             cacheStore,
		audit:             recorder,
		metadataTTL:       time.Hour,
		requireProvenance: true,
		provenance:        provenanceVerifier,
	})

	req := httptest.NewRequest(http.MethodGet, "/npm/left-pad/-/left-pad-1.0.0.tgz", nil)
	resp := httptest.NewRecorder()
	proxy.ServeHTTP(resp, req)
	if resp.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, body = %s", resp.Code, resp.Body.String())
	}
	if got := upstreamState.tarballRequests(); got != 1 {
		t.Fatalf("tarball upstream requests = %d, want 1", got)
	}
	assertNoCachedTarball(t, cacheStore, req.Context(), tarball)
	if got := provenanceVerifier.callCount(); got != 1 {
		t.Fatalf("provenance calls = %d, want 1", got)
	}

	entries := recorder.entries()
	if len(entries) != 1 {
		t.Fatalf("audit entries = %d, want 1", len(entries))
	}
	if entries[0].PolicyDecision != core.PolicyDeny {
		t.Fatalf("policy decision = %q, want %q", entries[0].PolicyDecision, core.PolicyDeny)
	}
	if entries[0].Verification.Provenance != core.VerificationMissing {
		t.Fatalf("provenance status = %q, want %q", entries[0].Verification.Provenance, core.VerificationMissing)
	}
	if entries[0].CacheOutcome != core.CacheOutcomeMiss {
		t.Fatalf("cache outcome = %q, want %q", entries[0].CacheOutcome, core.CacheOutcomeMiss)
	}
}

func TestProxyRequiredProvenanceDeniesInvalidAttestationAndDoesNotCache(t *testing.T) {
	tarball := []byte("package tarball bytes")
	upstreamServer := npmUpstream(t, "left-pad", "1.0.0", time.Now().Add(-10*24*time.Hour), tarball)
	defer upstreamServer.Close()

	cacheStore, err := cachepkg.NewFilesystemStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	recorder := &memoryRecorder{}
	proxy := newTestNPMProxyWithOptions(t, upstreamServer.URL, testProxyOptions{
		cooldownDays:      7,
		cache:             cacheStore,
		audit:             recorder,
		metadataTTL:       time.Hour,
		requireProvenance: true,
		provenance: &stubProvenanceVerifier{
			result: core.VerificationResult{
				Provenance:    core.VerificationInvalid,
				FailureReason: "verify sigstore provenance bundle: attestation mismatch",
			},
		},
	})

	req := httptest.NewRequest(http.MethodGet, "/npm/left-pad/-/left-pad-1.0.0.tgz", nil)
	resp := httptest.NewRecorder()
	proxy.ServeHTTP(resp, req)
	if resp.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, body = %s", resp.Code, resp.Body.String())
	}
	assertNoCachedTarball(t, cacheStore, req.Context(), tarball)

	entries := recorder.entries()
	if len(entries) != 1 {
		t.Fatalf("audit entries = %d, want 1", len(entries))
	}
	if entries[0].Verification.Provenance != core.VerificationInvalid {
		t.Fatalf("provenance status = %q, want %q", entries[0].Verification.Provenance, core.VerificationInvalid)
	}
	if !strings.Contains(entries[0].PolicyReason, "attestation mismatch") {
		t.Fatalf("policy reason = %q, want attestation mismatch", entries[0].PolicyReason)
	}
}

func TestProxyRequiredProvenanceCachesAfterSuccessfulAttestation(t *testing.T) {
	tarball := []byte("package tarball bytes")
	upstreamServer, upstreamState := npmUpstreamWithState(t, "left-pad", "1.0.0", time.Now().Add(-10*24*time.Hour), tarball, nil)
	defer upstreamServer.Close()

	cacheStore, err := cachepkg.NewFilesystemStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	recorder := &memoryRecorder{}
	provenanceVerifier := &stubProvenanceVerifier{
		result: core.VerificationResult{
			Provenance:     core.VerificationOK,
			SignerIdentity: "https://github.com/example/project/.github/workflows/release.yml@refs/heads/main",
			SubjectDigest:  "sha512:test",
		},
	}
	proxy := newTestNPMProxyWithOptions(t, upstreamServer.URL, testProxyOptions{
		cooldownDays:      7,
		cache:             cacheStore,
		audit:             recorder,
		metadataTTL:       time.Hour,
		requireProvenance: true,
		provenance:        provenanceVerifier,
	})

	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "/npm/left-pad/-/left-pad-1.0.0.tgz", nil)
		resp := httptest.NewRecorder()
		proxy.ServeHTTP(resp, req)
		if resp.Code != http.StatusOK {
			t.Fatalf("request %d status = %d, body = %s", i+1, resp.Code, resp.Body.String())
		}
		if string(resp.Body.Bytes()) != string(tarball) {
			t.Fatalf("request %d body = %q", i+1, resp.Body.String())
		}
	}
	if got := upstreamState.tarballRequests(); got != 1 {
		t.Fatalf("tarball upstream requests = %d, want 1", got)
	}
	cached, ok, err := cacheStore.GetBlob(context.Background(), cachedTarballRequest(), integrity(tarball))
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("successfully provenanced tarball was not cached")
	}
	defer cached.Close()
	cachedBody, err := cached.BodyBytes()
	if err != nil {
		t.Fatal(err)
	}
	if string(cachedBody) != string(tarball) {
		t.Fatalf("cached body = %q, want %q", cachedBody, tarball)
	}

	entries := recorder.entries()
	if len(entries) != 2 {
		t.Fatalf("audit entries = %d, want 2", len(entries))
	}
	if entries[0].Verification.Provenance != core.VerificationOK {
		t.Fatalf("first provenance status = %q, want %q", entries[0].Verification.Provenance, core.VerificationOK)
	}
	if entries[1].CacheOutcome != core.CacheOutcomeHitCold {
		t.Fatalf("second cache outcome = %q, want %q", entries[1].CacheOutcome, core.CacheOutcomeHitCold)
	}
	if entries[0].Verification.SignerIdentity != provenanceVerifier.result.SignerIdentity {
		t.Fatalf("audit signer identity = %q, want %q", entries[0].Verification.SignerIdentity, provenanceVerifier.result.SignerIdentity)
	}
}

func TestProxyDeduplicatesConcurrentBlobFetches(t *testing.T) {
	tarball := []byte("dedup tarball bytes")
	gate := make(chan struct{})
	released := false
	var hits int
	var mu sync.Mutex
	mux := http.NewServeMux()
	mux.HandleFunc("/left-pad", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		serverHost := r.Host
		_, _ = fmt.Fprintf(w, `{
            "name": "left-pad",
            "time": {"1.0.0": %q},
            "versions": {"1.0.0": {"dist": {"tarball": "http://%s/left-pad/-/left-pad-1.0.0.tgz", "integrity": %q}}}
        }`, time.Now().Add(-10*24*time.Hour).UTC().Format(time.RFC3339), serverHost, integrity(tarball))
	})
	mux.HandleFunc("/left-pad/-/left-pad-1.0.0.tgz", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		<-gate
		_, _ = w.Write(tarball)
	})
	upstreamServer := httptest.NewServer(mux)
	defer upstreamServer.Close()

	proxy := newTestNPMProxy(t, upstreamServer.URL, 7)

	const N = 5
	codes := make([]int, N)
	bodies := make([][]byte, N)
	var wg sync.WaitGroup
	wg.Add(N)
	for i := 0; i < N; i++ {
		go func(i int) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/npm/left-pad/-/left-pad-1.0.0.tgz", nil)
			resp := httptest.NewRecorder()
			proxy.ServeHTTP(resp, req)
			codes[i] = resp.Code
			bodies[i] = append([]byte(nil), resp.Body.Bytes()...)
		}(i)
	}

	// Wait for at least one upstream hit, then release the gate.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		count := hits
		mu.Unlock()
		if count >= 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !released {
		close(gate)
		released = true
	}
	wg.Wait()

	mu.Lock()
	upstreamHits := hits
	mu.Unlock()
	if upstreamHits != 1 {
		t.Errorf("upstream hits = %d, want 1 (singleflight should have deduplicated)", upstreamHits)
	}
	for i, code := range codes {
		if code != http.StatusOK {
			t.Errorf("request %d status = %d body = %s", i, code, bodies[i])
		}
		if string(bodies[i]) != string(tarball) {
			t.Errorf("request %d body mismatch", i)
		}
	}
}

func TestProxyTrustStateRecordsAfterSuccessfulServe(t *testing.T) {
	tarball := []byte("package tarball bytes")
	upstreamServer := npmUpstream(t, "left-pad", "1.0.0", time.Now().Add(-10*24*time.Hour), tarball)
	defer upstreamServer.Close()

	provenanceVerifier := &stubProvenanceVerifier{
		result: core.VerificationResult{
			Provenance:     core.VerificationOK,
			SignerIdentity: "https://github.com/example/project/.github/workflows/release.yml@refs/heads/main",
			SubjectDigest:  "sha512:test",
		},
	}
	store := truststate.NewMemoryStore()
	proxy := newTestNPMProxyWithOptions(t, upstreamServer.URL, testProxyOptions{
		cooldownDays:      7,
		requireProvenance: true,
		provenance:        provenanceVerifier,
		trustState:        store,
	})

	req := httptest.NewRequest(http.MethodGet, "/npm/left-pad/-/left-pad-1.0.0.tgz", nil)
	resp := httptest.NewRecorder()
	proxy.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", resp.Code, resp.Body.String())
	}

	snap, err := store.Get(context.Background(), "npm", "left-pad")
	if err != nil {
		t.Fatalf("trust store Get: %v", err)
	}
	if !snap.Found || snap.Level != core.TrustLevelProvenance || snap.Version != "1.0.0" {
		t.Fatalf("trust snapshot = %+v, want level=%d version=1.0.0", snap, core.TrustLevelProvenance)
	}
}

func TestProxyTrustStateDeniesDowngrade(t *testing.T) {
	tarball := []byte("package tarball bytes")
	upstreamServer := npmUpstream(t, "left-pad", "1.0.0", time.Now().Add(-10*24*time.Hour), tarball)
	defer upstreamServer.Close()

	store := truststate.NewMemoryStore()
	// Seed the store as if a previous request had served at provenance level.
	if err := store.Upsert(context.Background(), "npm", "left-pad", "0.9.0", core.TrustLevelProvenance, time.Now()); err != nil {
		t.Fatalf("seed trust store: %v", err)
	}

	recorder := &memoryRecorder{}
	proxy := newTestNPMProxyWithOptions(t, upstreamServer.URL, testProxyOptions{
		cooldownDays: 7,
		audit:        recorder,
		trustState:   store,
		// no provenance verifier configured: this request will only achieve TrustLevelHash
	})

	req := httptest.NewRequest(http.MethodGet, "/npm/left-pad/-/left-pad-1.0.0.tgz", nil)
	resp := httptest.NewRecorder()
	proxy.ServeHTTP(resp, req)
	if resp.Code != http.StatusBadGateway {
		t.Fatalf("status = %d body = %s, want 502 (trust downgrade)", resp.Code, resp.Body.String())
	}
	if !strings.Contains(resp.Body.String(), policy.ReasonTrustDowngrade) {
		t.Errorf("response body %q does not mention trust_downgrade", resp.Body.String())
	}

	entries := recorder.entries()
	if len(entries) == 0 {
		t.Fatal("expected at least one audit entry")
	}
	last := entries[len(entries)-1]
	if last.PolicyDecision != core.PolicyDeny {
		t.Errorf("audit decision = %q, want %q", last.PolicyDecision, core.PolicyDeny)
	}
	if last.PolicyReason != policy.ReasonTrustDowngrade {
		t.Errorf("audit reason = %q, want %q", last.PolicyReason, policy.ReasonTrustDowngrade)
	}
	if !last.Verification.TrustDowngraded {
		t.Error("audit verification.TrustDowngraded should be true")
	}

	snap, _ := store.Get(context.Background(), "npm", "left-pad")
	if snap.Level != core.TrustLevelProvenance {
		t.Errorf("trust level should remain at %d, got %d", core.TrustLevelProvenance, snap.Level)
	}
}

func TestProxyAuditsUnsupportedMethod(t *testing.T) {
	tarball := []byte("package tarball bytes")
	upstreamServer := npmUpstream(t, "left-pad", "1.0.0", time.Now().Add(-10*24*time.Hour), tarball)
	defer upstreamServer.Close()

	recorder := &memoryRecorder{}
	proxy := newTestNPMProxyWithOptions(t, upstreamServer.URL, testProxyOptions{
		cooldownDays: 7,
		audit:        recorder,
	})

	req := httptest.NewRequest(http.MethodPost, "/npm/left-pad", strings.NewReader("{}"))
	resp := httptest.NewRecorder()
	proxy.ServeHTTP(resp, req)
	if resp.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, body = %s", resp.Code, resp.Body.String())
	}

	entries := recorder.entries()
	if len(entries) != 1 {
		t.Fatalf("audit entries = %d, want 1", len(entries))
	}
	if entries[0].PolicyDecision != core.PolicyDeny {
		t.Fatalf("policy decision = %q, want %q", entries[0].PolicyDecision, core.PolicyDeny)
	}
	if entries[0].PolicyReason != "method not allowed" {
		t.Fatalf("policy reason = %q, want method not allowed", entries[0].PolicyReason)
	}
	if entries[0].RequestKind != core.RequestKindOther {
		t.Fatalf("request kind = %q, want %q", entries[0].RequestKind, core.RequestKindOther)
	}
}

func TestProxyLogsStructuredRequestLifecycle(t *testing.T) {
	tarball := []byte("package tarball bytes")
	upstreamServer := npmUpstream(t, "left-pad", "1.0.0", time.Now().Add(-10*24*time.Hour), tarball)
	defer upstreamServer.Close()

	var logBuffer bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuffer, &slog.HandlerOptions{Level: slog.LevelInfo}))
	proxy := newTestNPMProxyWithOptions(t, upstreamServer.URL, testProxyOptions{
		cooldownDays: 7,
		logger:       logger,
	})

	req := httptest.NewRequest(http.MethodGet, "/npm/left-pad/-/left-pad-1.0.0.tgz", nil)
	resp := httptest.NewRecorder()
	proxy.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", resp.Code, resp.Body.String())
	}

	logs := strings.Split(strings.TrimSpace(logBuffer.String()), "\n")
	if len(logs) != 1 {
		t.Fatalf("log lines = %d, want 1: %s", len(logs), logBuffer.String())
	}
	var entry map[string]any
	if err := json.Unmarshal([]byte(logs[0]), &entry); err != nil {
		t.Fatalf("unmarshal log entry: %v\n%s", err, logs[0])
	}

	assertLogString(t, entry, "msg", "proxy request completed")
	assertLogString(t, entry, "ecosystem", "npm")
	assertLogString(t, entry, "package", "left-pad")
	assertLogString(t, entry, "version", "1.0.0")
	assertLogString(t, entry, "request_kind", string(core.RequestKindBlob))
	assertLogString(t, entry, "policy_decision", string(core.PolicyAllow))
	assertLogString(t, entry, "cache_outcome", string(core.CacheOutcomeBypass))
	assertLogNumberEqual(t, entry, "status_code", http.StatusOK)
	assertLogNumber(t, entry, "upstream_ms")
	assertLogNumber(t, entry, "request_ms")

	verification, ok := entry["verification_result"].(map[string]any)
	if !ok {
		t.Fatalf("verification_result = %#v, want object", entry["verification_result"])
	}
	assertLogString(t, verification, "hash", string(core.VerificationOK))
	assertLogString(t, verification, "provenance", string(core.VerificationNotRequired))
}

// TestProxy_UpstreamMetadata404_Returns404 covers the case where a blob
// request points at a package the upstream registry has never heard of.
// Previously this surfaced as a 403 "publish time unknown" deny because
// distributionMetadata silently swallowed the 404. Now the proxy passes
// the 404 through and does not pollute the audit log with a misleading
// policy denial.
func TestProxy_UpstreamMetadata404_Returns404(t *testing.T) {
	upstreamServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer upstreamServer.Close()

	recorder := &memoryRecorder{}
	proxy := newTestNPMProxyWithOptions(t, upstreamServer.URL, testProxyOptions{
		cooldownDays: 7,
		audit:        recorder,
	})

	req := httptest.NewRequest(http.MethodGet, "/npm/this-pkg-does-not-exist/-/this-pkg-does-not-exist-1.0.0.tgz", nil)
	resp := httptest.NewRecorder()
	proxy.ServeHTTP(resp, req)
	if resp.Code != http.StatusNotFound {
		t.Fatalf("status = %d, body = %s; want 404", resp.Code, resp.Body.String())
	}
	if strings.Contains(resp.Body.String(), policy.ReasonPublishTimeUnknown) {
		t.Fatalf("404 body leaked publish-time-unknown reason: %s", resp.Body.String())
	}

	entries := recorder.entries()
	if len(entries) != 1 {
		t.Fatalf("audit entries = %d, want 1", len(entries))
	}
	if entries[0].PolicyReason == policy.ReasonPublishTimeUnknown {
		t.Fatalf("audit policy_reason = %q; should not record publish-time-unknown for an upstream 404", entries[0].PolicyReason)
	}
	if entries[0].PolicyDecision == core.PolicyDeny && entries[0].PolicyReason == policy.ReasonPublishTimeUnknown {
		t.Fatalf("audit recorded a policy deny for what was really an upstream not-found")
	}
}

// TestProxy_MalformedBlobPath_Returns400 covers a tarball URL with a
// missing version component (e.g. "/npm/lodash/-/" or "/npm/lodash/-/.tgz").
// The adapter parses the request as a blob with empty version. Previously
// the proxy ran policy against an empty DistributionMetadata and denied
// with 403 "publish time unknown"; it should now refuse with 400.
func TestProxy_MalformedBlobPath_Returns400(t *testing.T) {
	upstreamServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("upstream should not be contacted for a malformed request, got %s", r.URL.Path)
	}))
	defer upstreamServer.Close()

	recorder := &memoryRecorder{}
	proxy := newTestNPMProxyWithOptions(t, upstreamServer.URL, testProxyOptions{
		cooldownDays: 7,
		audit:        recorder,
	})

	req := httptest.NewRequest(http.MethodGet, "/npm/lodash/-/", nil)
	resp := httptest.NewRecorder()
	proxy.ServeHTTP(resp, req)
	if resp.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, body = %s; want 400", resp.Code, resp.Body.String())
	}
	if strings.Contains(resp.Body.String(), policy.ReasonPublishTimeUnknown) {
		t.Fatalf("400 body leaked publish-time-unknown reason: %s", resp.Body.String())
	}
	if !strings.Contains(resp.Body.String(), "missing package name or version") {
		t.Fatalf("400 body should mention missing version, got: %s", resp.Body.String())
	}

	entries := recorder.entries()
	if len(entries) != 1 {
		t.Fatalf("audit entries = %d, want 1", len(entries))
	}
	if entries[0].PolicyReason == policy.ReasonPublishTimeUnknown {
		t.Fatalf("audit policy_reason = %q; malformed blob should not log publish-time-unknown", entries[0].PolicyReason)
	}
}

// TestProxy_UpstreamMetadata5xx_Returns502 covers transient upstream
// outages. Like 404s, these were previously routed into a 403 "publish
// time unknown" deny; they should be 502 bad-gateway.
func TestProxy_UpstreamMetadata5xx_Returns502(t *testing.T) {
	upstreamServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream temporarily unavailable", http.StatusServiceUnavailable)
	}))
	defer upstreamServer.Close()

	recorder := &memoryRecorder{}
	proxy := newTestNPMProxyWithOptions(t, upstreamServer.URL, testProxyOptions{
		cooldownDays: 7,
		audit:        recorder,
	})

	req := httptest.NewRequest(http.MethodGet, "/npm/left-pad/-/left-pad-1.0.0.tgz", nil)
	resp := httptest.NewRecorder()
	proxy.ServeHTTP(resp, req)
	if resp.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, body = %s; want 502", resp.Code, resp.Body.String())
	}
	if strings.Contains(resp.Body.String(), policy.ReasonPublishTimeUnknown) {
		t.Fatalf("502 body leaked publish-time-unknown reason: %s", resp.Body.String())
	}

	entries := recorder.entries()
	if len(entries) != 1 {
		t.Fatalf("audit entries = %d, want 1", len(entries))
	}
	if entries[0].PolicyReason == policy.ReasonPublishTimeUnknown {
		t.Fatalf("audit policy_reason = %q; upstream 5xx should not log publish-time-unknown", entries[0].PolicyReason)
	}
}

// TestProxy_LegitimateUnknownPublishTime_StillDenies pins the regression
// guard: when the metadata fetch succeeds (HTTP 200) but the adapter
// cannot extract a publish timestamp from the body and no fallback
// PublishTimeSource resolves one either, the proxy must still deny with
// 403 "publish time unknown". The fix above is only meant to route
// fetch failures around the policy — never to suppress a real policy
// decision.
func TestProxy_LegitimateUnknownPublishTime_StillDenies(t *testing.T) {
	// Serve a syntactically valid npm packument that omits the `time`
	// map so DistributionMetadata returns PublishedAt=nil while the
	// HTTP exchange itself is a clean 200.
	upstreamServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		serverHost := r.Host
		_, _ = fmt.Fprintf(w, `{
            "name": "left-pad",
            "versions": {
                "1.0.0": {
                    "dist": {
                        "tarball": "http://%s/left-pad/-/left-pad-1.0.0.tgz",
                        "integrity": %q
                    }
                }
            }
        }`, serverHost, integrity([]byte("doesn't matter, never reached")))
	}))
	defer upstreamServer.Close()

	recorder := &memoryRecorder{}
	proxy := newTestNPMProxyWithOptions(t, upstreamServer.URL, testProxyOptions{
		cooldownDays: 7,
		audit:        recorder,
	})

	req := httptest.NewRequest(http.MethodGet, "/npm/left-pad/-/left-pad-1.0.0.tgz", nil)
	resp := httptest.NewRecorder()
	proxy.ServeHTTP(resp, req)
	if resp.Code != http.StatusForbidden {
		t.Fatalf("status = %d, body = %s; want 403 (legitimate publish-time-unknown deny)", resp.Code, resp.Body.String())
	}
	if !strings.Contains(resp.Body.String(), policy.ReasonPublishTimeUnknown) {
		t.Fatalf("403 body missing publish-time-unknown reason: %s", resp.Body.String())
	}

	entries := recorder.entries()
	if len(entries) != 1 {
		t.Fatalf("audit entries = %d, want 1", len(entries))
	}
	if entries[0].PolicyDecision != core.PolicyDeny {
		t.Fatalf("audit policy_decision = %q, want %q", entries[0].PolicyDecision, core.PolicyDeny)
	}
	if entries[0].PolicyReason != policy.ReasonPublishTimeUnknown {
		t.Fatalf("audit policy_reason = %q, want %q", entries[0].PolicyReason, policy.ReasonPublishTimeUnknown)
	}
}

// TestProxy_AuditCapturesStatusCode pins that the audit entry recorded
// for every proxied request carries the HTTP status actually served, so
// the audit log can distinguish 200 (full body) from 206 (range) from
// 304 (conditional) from 403 (policy deny). Before status_code lived on
// audit.Entry these four cases were indistinguishable downstream.
func TestProxy_AuditCapturesStatusCode(t *testing.T) {
	t.Run("200 metadata allow", func(t *testing.T) {
		tarball := []byte("package tarball bytes")
		upstreamServer := npmUpstream(t, "left-pad", "1.0.0", time.Now().Add(-10*24*time.Hour), tarball)
		defer upstreamServer.Close()

		recorder := &memoryRecorder{}
		proxy := newTestNPMProxyWithOptions(t, upstreamServer.URL, testProxyOptions{
			cooldownDays: 7,
			audit:        recorder,
		})

		req := httptest.NewRequest(http.MethodGet, "/npm/left-pad", nil)
		resp := httptest.NewRecorder()
		proxy.ServeHTTP(resp, req)
		if resp.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", resp.Code, resp.Body.String())
		}
		entries := recorder.entries()
		if len(entries) != 1 {
			t.Fatalf("audit entries = %d, want 1", len(entries))
		}
		if entries[0].StatusCode != http.StatusOK {
			t.Fatalf("audit status_code = %d, want %d", entries[0].StatusCode, http.StatusOK)
		}
	})

	t.Run("304 conditional matching etag", func(t *testing.T) {
		tarball := []byte("package tarball bytes")
		upstreamServer := npmUpstream(t, "left-pad", "1.0.0", time.Now().Add(-10*24*time.Hour), tarball)
		defer upstreamServer.Close()

		recorder := &memoryRecorder{}
		proxy := newTestNPMProxyWithOptions(t, upstreamServer.URL, testProxyOptions{
			cooldownDays: 7,
			audit:        recorder,
		})

		// First request: warm the blob through and learn the ETag the
		// proxy serves (derived from the verified SHA256).
		req1 := httptest.NewRequest(http.MethodGet, "/npm/left-pad/-/left-pad-1.0.0.tgz", nil)
		resp1 := httptest.NewRecorder()
		proxy.ServeHTTP(resp1, req1)
		if resp1.Code != http.StatusOK {
			t.Fatalf("first request status = %d, body = %s", resp1.Code, resp1.Body.String())
		}
		etag := resp1.Header().Get("ETag")
		if etag == "" {
			t.Fatalf("first response missing ETag header")
		}

		// Second request: same URL, conditional. Must come back 304.
		req2 := httptest.NewRequest(http.MethodGet, "/npm/left-pad/-/left-pad-1.0.0.tgz", nil)
		req2.Header.Set("If-None-Match", etag)
		resp2 := httptest.NewRecorder()
		proxy.ServeHTTP(resp2, req2)
		if resp2.Code != http.StatusNotModified {
			t.Fatalf("conditional request status = %d, body = %s", resp2.Code, resp2.Body.String())
		}
		entries := recorder.entries()
		if len(entries) != 2 {
			t.Fatalf("audit entries = %d, want 2", len(entries))
		}
		if entries[0].StatusCode != http.StatusOK {
			t.Fatalf("first audit status_code = %d, want %d", entries[0].StatusCode, http.StatusOK)
		}
		if entries[1].StatusCode != http.StatusNotModified {
			t.Fatalf("second audit status_code = %d, want %d", entries[1].StatusCode, http.StatusNotModified)
		}
	})

	t.Run("206 range request", func(t *testing.T) {
		tarball := []byte("package tarball bytes")
		upstreamServer := npmUpstream(t, "left-pad", "1.0.0", time.Now().Add(-10*24*time.Hour), tarball)
		defer upstreamServer.Close()

		recorder := &memoryRecorder{}
		proxy := newTestNPMProxyWithOptions(t, upstreamServer.URL, testProxyOptions{
			cooldownDays: 7,
			audit:        recorder,
		})

		req := httptest.NewRequest(http.MethodGet, "/npm/left-pad/-/left-pad-1.0.0.tgz", nil)
		req.Header.Set("Range", "bytes=0-3")
		resp := httptest.NewRecorder()
		proxy.ServeHTTP(resp, req)
		if resp.Code != http.StatusPartialContent {
			t.Fatalf("range request status = %d, body = %s", resp.Code, resp.Body.String())
		}
		entries := recorder.entries()
		if len(entries) != 1 {
			t.Fatalf("audit entries = %d, want 1", len(entries))
		}
		if entries[0].StatusCode != http.StatusPartialContent {
			t.Fatalf("audit status_code = %d, want %d", entries[0].StatusCode, http.StatusPartialContent)
		}
	})

	t.Run("403 cooldown deny", func(t *testing.T) {
		tarball := []byte("package tarball bytes")
		upstreamServer, _ := npmUpstreamWithState(t, "left-pad", "1.0.0", time.Now().Add(-1*time.Hour), tarball, nil)
		defer upstreamServer.Close()

		recorder := &memoryRecorder{}
		proxy := newTestNPMProxyWithOptions(t, upstreamServer.URL, testProxyOptions{
			cooldownDays: 7,
			audit:        recorder,
		})

		req := httptest.NewRequest(http.MethodGet, "/npm/left-pad/-/left-pad-1.0.0.tgz", nil)
		resp := httptest.NewRecorder()
		proxy.ServeHTTP(resp, req)
		if resp.Code != http.StatusForbidden {
			t.Fatalf("status = %d, body = %s", resp.Code, resp.Body.String())
		}
		entries := recorder.entries()
		if len(entries) != 1 {
			t.Fatalf("audit entries = %d, want 1", len(entries))
		}
		if entries[0].StatusCode != http.StatusForbidden {
			t.Fatalf("audit status_code = %d, want %d", entries[0].StatusCode, http.StatusForbidden)
		}
		if entries[0].PolicyDecision != core.PolicyDeny {
			t.Fatalf("audit policy_decision = %q, want deny", entries[0].PolicyDecision)
		}
	})
}

// TestProxy_AuditCapturesMethod pins that the audit entry recorded for
// every proxied request carries the HTTP method actually served, so the
// audit log can distinguish HEAD probes from GET downloads, and 405-denied
// POSTs from any of the above. Before method lived on audit.Entry these
// were indistinguishable downstream.
func TestProxy_AuditCapturesMethod(t *testing.T) {
	t.Run("GET blob allow", func(t *testing.T) {
		tarball := []byte("package tarball bytes")
		upstreamServer := npmUpstream(t, "left-pad", "1.0.0", time.Now().Add(-10*24*time.Hour), tarball)
		defer upstreamServer.Close()

		recorder := &memoryRecorder{}
		proxy := newTestNPMProxyWithOptions(t, upstreamServer.URL, testProxyOptions{
			cooldownDays: 7,
			audit:        recorder,
		})

		req := httptest.NewRequest(http.MethodGet, "/npm/left-pad/-/left-pad-1.0.0.tgz", nil)
		resp := httptest.NewRecorder()
		proxy.ServeHTTP(resp, req)
		if resp.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", resp.Code, resp.Body.String())
		}
		entries := recorder.entries()
		if len(entries) != 1 {
			t.Fatalf("audit entries = %d, want 1", len(entries))
		}
		if entries[0].Method != http.MethodGet {
			t.Fatalf("audit method = %q, want %q", entries[0].Method, http.MethodGet)
		}
	})

	t.Run("HEAD blob allow", func(t *testing.T) {
		tarball := []byte("package tarball bytes")
		upstreamServer := npmUpstream(t, "left-pad", "1.0.0", time.Now().Add(-10*24*time.Hour), tarball)
		defer upstreamServer.Close()

		recorder := &memoryRecorder{}
		proxy := newTestNPMProxyWithOptions(t, upstreamServer.URL, testProxyOptions{
			cooldownDays: 7,
			audit:        recorder,
		})

		req := httptest.NewRequest(http.MethodHead, "/npm/left-pad/-/left-pad-1.0.0.tgz", nil)
		resp := httptest.NewRecorder()
		proxy.ServeHTTP(resp, req)
		if resp.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", resp.Code, resp.Body.String())
		}
		entries := recorder.entries()
		if len(entries) != 1 {
			t.Fatalf("audit entries = %d, want 1", len(entries))
		}
		if entries[0].Method != http.MethodHead {
			t.Fatalf("audit method = %q, want %q", entries[0].Method, http.MethodHead)
		}
	})

	t.Run("POST denied with 405", func(t *testing.T) {
		tarball := []byte("package tarball bytes")
		upstreamServer := npmUpstream(t, "left-pad", "1.0.0", time.Now().Add(-10*24*time.Hour), tarball)
		defer upstreamServer.Close()

		recorder := &memoryRecorder{}
		proxy := newTestNPMProxyWithOptions(t, upstreamServer.URL, testProxyOptions{
			cooldownDays: 7,
			audit:        recorder,
		})

		req := httptest.NewRequest(http.MethodPost, "/npm/left-pad/-/left-pad-1.0.0.tgz", nil)
		resp := httptest.NewRecorder()
		proxy.ServeHTTP(resp, req)
		if resp.Code != http.StatusMethodNotAllowed {
			t.Fatalf("status = %d, body = %s", resp.Code, resp.Body.String())
		}
		entries := recorder.entries()
		if len(entries) != 1 {
			t.Fatalf("audit entries = %d, want 1", len(entries))
		}
		if entries[0].Method != http.MethodPost {
			t.Fatalf("audit method = %q, want %q", entries[0].Method, http.MethodPost)
		}
		if entries[0].StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("audit status_code = %d, want %d", entries[0].StatusCode, http.StatusMethodNotAllowed)
		}
	})
}

func defaultTestEvaluator(t *testing.T) *celpkg.Evaluator {
	t.Helper()
	bundle, err := celpkg.DefaultBundle()
	if err != nil {
		t.Fatalf("DefaultBundle: %v", err)
	}
	evaluator, err := celpkg.New(bundle)
	if err != nil {
		t.Fatalf("celpkg.New: %v", err)
	}
	return evaluator
}

func newTestNPMProxy(t *testing.T, upstreamURL string, cooldownDays int) http.Handler {
	t.Helper()
	return newTestNPMProxyWithOptions(t, upstreamURL, testProxyOptions{cooldownDays: cooldownDays})
}

type testProxyOptions struct {
	cooldownDays         int
	cache                cachepkg.Store
	audit                audit.Recorder
	metadataTTL          time.Duration
	logger               *slog.Logger
	metrics              *metricspkg.Metrics
	requireProvenance    bool
	provenance           verify.ProvenanceVerifier
	trustState           truststate.Store
	clientIdentityHeader string
}

func newTestNPMProxyWithOptions(t *testing.T, upstreamURL string, options testProxyOptions) http.Handler {
	t.Helper()
	upstreamClient, err := upstream.NewClient(upstreamURL, upstreamServerClient())
	if err != nil {
		t.Fatal(err)
	}
	recorder := options.audit
	if recorder == nil {
		recorder = audit.NewNoopRecorder()
	}
	logger := options.logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	proxy, err := NewProxy(ProxyConfig{
		Adapter:  npm.NewAdapter("/npm/"),
		Upstream: upstreamClient,
		Policy: policy.NewEngine(policy.EngineConfig{
			CooldownDays: options.cooldownDays,
			Capabilities: policy.CapabilityFlags{
				RequireProvenance:    options.requireProvenance,
				ProvenanceEcosystems: map[string]bool{"npm": true},
			},
		}, defaultTestEvaluator(t)),
		Audit:                recorder,
		Cache:                options.cache,
		TrustState:           options.trustState,
		Provenance:           options.provenance,
		PathPrefix:           "/npm/",
		PublicURL:            "http://proxy.test",
		Logger:               logger,
		MetadataTTL:          options.metadataTTL,
		Metrics:              options.metrics,
		ClientIdentityHeader: options.clientIdentityHeader,
	})
	if err != nil {
		t.Fatal(err)
	}
	return proxy
}

func newTestPyPIProxy(t *testing.T, upstreamURL string, cooldownDays int) http.Handler {
	t.Helper()
	return newTestPyPIProxyWithOptions(t, upstreamURL, testProxyOptions{cooldownDays: cooldownDays})
}

func newTestPyPIProxyWithOptions(t *testing.T, upstreamURL string, options testProxyOptions) http.Handler {
	t.Helper()
	upstreamClient, err := upstream.NewClient(upstreamURL, upstreamServerClient())
	if err != nil {
		t.Fatal(err)
	}
	recorder := options.audit
	if recorder == nil {
		recorder = audit.NewNoopRecorder()
	}
	logger := options.logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	proxy, err := NewProxy(ProxyConfig{
		Adapter:  pypi.NewAdapter("/pypi/"),
		Upstream: upstreamClient,
		Policy: policy.NewEngine(policy.EngineConfig{
			CooldownDays: options.cooldownDays,
			Capabilities: policy.CapabilityFlags{
				RequireProvenance:    options.requireProvenance,
				ProvenanceEcosystems: map[string]bool{"pypi": true},
			},
		}, defaultTestEvaluator(t)),
		Audit:       recorder,
		Cache:       options.cache,
		TrustState:  options.trustState,
		Provenance:  options.provenance,
		PathPrefix:  "/pypi/",
		PublicURL:   "http://proxy.test",
		Logger:      logger,
		MetadataTTL: options.metadataTTL,
		Metrics:     options.metrics,
	})
	if err != nil {
		t.Fatal(err)
	}
	return proxy
}

func npmUpstream(t *testing.T, packageName, version string, publishedAt time.Time, tarball []byte) *httptest.Server {
	t.Helper()
	server, _ := npmUpstreamWithState(t, packageName, version, publishedAt, tarball, nil)
	return server
}

func npmUpstreamWithState(t *testing.T, packageName, version string, publishedAt time.Time, tarball, integrityBytes []byte) (*httptest.Server, *npmUpstreamState) {
	t.Helper()
	if integrityBytes == nil {
		integrityBytes = tarball
	}
	state := &npmUpstreamState{
		packageName:    packageName,
		version:        version,
		publishedAt:    publishedAt,
		tarball:        append([]byte(nil), tarball...),
		integrityBytes: append([]byte(nil), integrityBytes...),
	}
	var serverURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/"+packageName, func(w http.ResponseWriter, r *http.Request) {
		state.recordMetadataRequest()
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{
            "name": %q,
            "time": {%q: %q},
            "versions": {
                %q: {
                    "dist": {
                        "tarball": "%s/%s/-/%s-%s.tgz",
                        "integrity": "%s"
                    }
                }
            }
        }`, packageName, version, publishedAt.UTC().Format(time.RFC3339), version, serverURL, packageName, packageName, version, integrity(state.integrityBytes))
	})
	mux.HandleFunc("/"+packageName+"/-/"+packageName+"-"+version+".tgz", func(w http.ResponseWriter, r *http.Request) {
		state.recordTarballRequest()
		_, _ = w.Write(state.currentTarball())
	})
	server := httptest.NewServer(mux)
	serverURL = server.URL
	return server, state
}

type npmUpstreamState struct {
	mu                sync.Mutex
	packageName       string
	version           string
	publishedAt       time.Time
	tarball           []byte
	integrityBytes    []byte
	metadataRequestsN int
	tarballRequestsN  int
}

func (s *npmUpstreamState) recordMetadataRequest() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.metadataRequestsN++
}

func (s *npmUpstreamState) recordTarballRequest() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tarballRequestsN++
}

func (s *npmUpstreamState) currentTarball() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.tarball...)
}

func (s *npmUpstreamState) metadataRequests() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.metadataRequestsN
}

func (s *npmUpstreamState) tarballRequests() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tarballRequestsN
}

func pypiUpstreamWithState(t *testing.T, packageName, version string, publishedAt time.Time, distribution, digestBytes []byte) (*httptest.Server, *pypiUpstreamState) {
	t.Helper()
	if digestBytes == nil {
		digestBytes = distribution
	}
	state := &pypiUpstreamState{
		packageName:      packageName,
		version:          version,
		publishedAt:      publishedAt,
		distribution:     append([]byte(nil), distribution...),
		digestBytes:      append([]byte(nil), digestBytes...),
		distributionPath: "packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl",
		filename:         "sample_project-1.0.0-py3-none-any.whl",
	}
	var serverURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/pypi/"+packageName+"/json", func(w http.ResponseWriter, r *http.Request) {
		state.recordMetadataRequest()
		w.Header().Set("Content-Type", "application/json")
		fileURL := serverURL + "/" + state.distributionPath
		_, _ = fmt.Fprintf(w, `{
            "info": {"name": %q, "version": %q},
            "releases": {
                %q: [{
                    "filename": %q,
                    "url": %q,
                    "digests": {"sha256": %q},
                    "upload_time_iso_8601": %q
                }]
            },
            "urls": [{
                "filename": %q,
                "url": %q,
                "digests": {"sha256": %q},
                "upload_time_iso_8601": %q
            }]
        }`, packageName, version, version, state.filename, fileURL, pypiSHA256(state.digestBytes), publishedAt.UTC().Format(time.RFC3339Nano), state.filename, fileURL, pypiSHA256(state.digestBytes), publishedAt.UTC().Format(time.RFC3339Nano))
	})
	mux.HandleFunc("/simple/"+packageName+"/", func(w http.ResponseWriter, r *http.Request) {
		state.recordSimpleIndexRequest(r.Header.Get("Accept"))
		fileURL := serverURL + "/" + state.distributionPath + "#sha256=" + pypiSHA256(state.digestBytes)
		if strings.Contains(r.Header.Get("Accept"), "application/vnd.pypi.simple.v1+json") {
			w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
			payload := map[string]any{
				"meta":     map[string]any{"api-version": "1.1"},
				"name":     packageName,
				"versions": []string{version},
				"files": []map[string]any{
					{
						"filename":      state.filename,
						"url":           fileURL,
						"hashes":        map[string]string{"sha256": pypiSHA256(state.digestBytes)},
						"core-metadata": map[string]string{"sha256": pypiSHA256(state.coreMetadataBytes())},
						"upload-time":   publishedAt.UTC().Format(time.RFC3339Nano),
					},
				},
			}
			_ = json.NewEncoder(w).Encode(payload)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html><body>
<a href=%q data-requires-python=">=3.8" data-core-metadata=%q>%s</a>
</body></html>`, fileURL, "sha256="+pypiSHA256(state.coreMetadataBytes()), state.filename)
	})
	mux.HandleFunc("/"+state.distributionPath, func(w http.ResponseWriter, r *http.Request) {
		state.recordDistributionRequest()
		_, _ = w.Write(state.currentDistribution())
	})
	mux.HandleFunc("/"+state.distributionPath+".metadata", func(w http.ResponseWriter, r *http.Request) {
		state.recordCoreMetadataRequest()
		_, _ = w.Write(state.coreMetadataBytes())
	})
	server := httptest.NewServer(mux)
	serverURL = server.URL
	return server, state
}

type pypiUpstreamState struct {
	mu                     sync.Mutex
	packageName            string
	version                string
	publishedAt            time.Time
	distribution           []byte
	digestBytes            []byte
	coreMetadata           []byte
	distributionPath       string
	filename               string
	metadataRequestsN      int
	distributionRequestsN  int
	coreMetadataRequestsN  int
	simpleIndexAcceptCalls []string
}

func (s *pypiUpstreamState) recordMetadataRequest() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.metadataRequestsN++
}

func (s *pypiUpstreamState) recordDistributionRequest() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.distributionRequestsN++
}

func (s *pypiUpstreamState) currentDistribution() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.distribution...)
}

func (s *pypiUpstreamState) metadataRequests() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.metadataRequestsN
}

func (s *pypiUpstreamState) distributionRequests() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.distributionRequestsN
}

func (s *pypiUpstreamState) recordCoreMetadataRequest() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.coreMetadataRequestsN++
}

func (s *pypiUpstreamState) coreMetadataRequests() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.coreMetadataRequestsN
}

func (s *pypiUpstreamState) recordSimpleIndexRequest(accept string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.simpleIndexAcceptCalls = append(s.simpleIndexAcceptCalls, accept)
}

func (s *pypiUpstreamState) simpleIndexAccepts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.simpleIndexAcceptCalls))
	copy(out, s.simpleIndexAcceptCalls)
	return out
}

func (s *pypiUpstreamState) coreMetadataBytes() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.coreMetadata == nil {
		return []byte("Metadata-Version: 2.1\nName: sample-project\nVersion: 1.0.0\n")
	}
	return append([]byte(nil), s.coreMetadata...)
}

type memoryRecorder struct {
	mu      sync.Mutex
	records []audit.Entry
}

func (r *memoryRecorder) Record(_ context.Context, entry audit.Entry) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.records = append(r.records, entry)
	return nil
}

func (r *memoryRecorder) Close() error {
	return nil
}

func (r *memoryRecorder) entries() []audit.Entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]audit.Entry(nil), r.records...)
}

type stubProvenanceVerifier struct {
	mu     sync.Mutex
	result core.VerificationResult
	calls  int
}

func (v *stubProvenanceVerifier) VerifyProvenance(context.Context, *core.Artifact) core.VerificationResult {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.calls++
	return v.result
}

func (v *stubProvenanceVerifier) callCount() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.calls
}

func assertNoCachedTarball(t *testing.T, cacheStore cachepkg.Store, ctx context.Context, tarball []byte) {
	t.Helper()
	cached, ok, err := cacheStore.GetBlob(ctx, cachedTarballRequest(), integrity(tarball))
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatalf("tarball was cached before required verification passed: sha256=%s", cached.SHA256)
	}
}

func cachedTarballRequest() core.PackageRequest {
	return core.PackageRequest{
		Ecosystem:   "npm",
		Name:        "left-pad",
		Version:     "1.0.0",
		Kind:        core.RequestKindBlob,
		Method:      http.MethodGet,
		Path:        "/npm/left-pad/-/left-pad-1.0.0.tgz",
		OriginalURL: "/npm/left-pad/-/left-pad-1.0.0.tgz",
	}
}

func integrity(body []byte) string {
	sum := sha512.Sum512(body)
	return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
}

func pypiSHA256(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func pypiNativeDigest(body []byte) string {
	return "sha256:" + pypiSHA256(body)
}

func firstHref(t *testing.T, body string) string {
	t.Helper()
	_, after, ok := strings.Cut(body, `href="`)
	if !ok {
		t.Fatalf("body missing href: %s", body)
	}
	href, _, ok := strings.Cut(after, `"`)
	if !ok {
		t.Fatalf("href not terminated: %s", body)
	}
	return href
}

func counterValue(t *testing.T, registry *prometheus.Registry, name string, labels map[string]string) float64 {
	t.Helper()
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		for _, metric := range family.GetMetric() {
			if len(metric.GetLabel()) != len(labels) {
				continue
			}
			matches := true
			for _, label := range metric.GetLabel() {
				if labels[label.GetName()] != label.GetValue() {
					matches = false
					break
				}
			}
			if matches {
				if metric.GetCounter() == nil {
					t.Fatalf("metric %q with labels %v is not a counter", name, labels)
				}
				return metric.GetCounter().GetValue()
			}
		}
	}
	t.Fatalf("metric %q with labels %v not found", name, labels)
	return 0
}

func upstreamServerClient() *http.Client {
	return &http.Client{Timeout: 5 * time.Second}
}

func assertLogString(t *testing.T, entry map[string]any, key, want string) {
	t.Helper()
	got, ok := entry[key].(string)
	if !ok {
		t.Fatalf("log field %s = %#v, want string %q", key, entry[key], want)
	}
	if got != want {
		t.Fatalf("log field %s = %q, want %q", key, got, want)
	}
}

func assertLogNumber(t *testing.T, entry map[string]any, key string) {
	t.Helper()
	got, ok := entry[key].(float64)
	if !ok {
		t.Fatalf("log field %s = %#v, want number", key, entry[key])
	}
	if got < 0 {
		t.Fatalf("log field %s = %v, want non-negative", key, got)
	}
}

func assertLogNumberEqual(t *testing.T, entry map[string]any, key string, want int) {
	t.Helper()
	got, ok := entry[key].(float64)
	if !ok {
		t.Fatalf("log field %s = %#v, want number %d", key, entry[key], want)
	}
	if got != float64(want) {
		t.Fatalf("log field %s = %v, want %d", key, got, want)
	}
}

// TestProxy_UnknownPathReturns404 covers the registry-only allowlist end to
// end: an unrecognised path under each ecosystem prefix must return 404 with
// a deterministic body, and must never reach the configured upstream. The
// test fails loudly if the upstream handler is invoked.
func TestProxy_UnknownPathReturns404(t *testing.T) {
	cases := []struct {
		name        string
		pathPrefix  string
		unknownPath string
		newAdapter  func(prefix string) ecosystem.Adapter
	}{
		{
			name:        "npm bare root",
			pathPrefix:  "/npm/",
			unknownPath: "/npm/",
			newAdapter:  func(p string) ecosystem.Adapter { return npm.NewAdapter(p) },
		},
		{
			name:        "pypi homepage",
			pathPrefix:  "/pypi/",
			unknownPath: "/pypi/about",
			newAdapter:  func(p string) ecosystem.Adapter { return pypi.NewAdapter(p) },
		},
		{
			name:        "pypi simple root index",
			pathPrefix:  "/pypi/",
			unknownPath: "/pypi/simple/",
			newAdapter:  func(p string) ecosystem.Adapter { return pypi.NewAdapter(p) },
		},
		{
			name:        "maven bare root",
			pathPrefix:  "/maven/",
			unknownPath: "/maven/",
			newAdapter:  func(p string) ecosystem.Adapter { return maven.NewAdapter(p) },
		},
		{
			name:        "maven gibberish",
			pathPrefix:  "/maven/",
			unknownPath: "/maven/foo/bar/baz/qux/quux",
			newAdapter:  func(p string) ecosystem.Adapter { return maven.NewAdapter(p) },
		},
		{
			name:        "rubygems bare root",
			pathPrefix:  "/rubygems/",
			unknownPath: "/rubygems/",
			newAdapter:  func(p string) ecosystem.Adapter { return rubygems.NewAdapter(p) },
		},
		{
			name:        "rubygems homepage",
			pathPrefix:  "/rubygems/",
			unknownPath: "/rubygems/about",
			newAdapter:  func(p string) ecosystem.Adapter { return rubygems.NewAdapter(p) },
		},
		{
			name:        "crates bare root",
			pathPrefix:  "/crates/",
			unknownPath: "/crates/",
			newAdapter:  func(p string) ecosystem.Adapter { return crates.NewAdapter(p) },
		},
		{
			name:        "crates gibberish",
			pathPrefix:  "/crates/",
			unknownPath: "/crates/random/garbage",
			newAdapter:  func(p string) ecosystem.Adapter { return crates.NewAdapter(p) },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			upstreamServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// Reaching upstream means the adapter forwarded a path
				// it shouldn't have — that's the bug this test guards
				// against. Fail loudly with the exact path that leaked
				// through.
				t.Errorf("upstream was called for unknown path %q (URL=%q)", tc.unknownPath, r.URL.String())
				http.Error(w, "should not reach upstream", http.StatusInternalServerError)
			}))
			defer upstreamServer.Close()

			upstreamClient, err := upstream.NewClient(upstreamServer.URL, upstreamServerClient())
			if err != nil {
				t.Fatal(err)
			}
			proxy, err := NewProxy(ProxyConfig{
				Adapter:  tc.newAdapter(tc.pathPrefix),
				Upstream: upstreamClient,
				Policy: policy.NewEngine(policy.EngineConfig{
					CooldownDays: 7,
				}, defaultTestEvaluator(t)),
				Audit:      audit.NewNoopRecorder(),
				PathPrefix: tc.pathPrefix,
				PublicURL:  "http://proxy.test",
				Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
			})
			if err != nil {
				t.Fatal(err)
			}

			req := httptest.NewRequest(http.MethodGet, tc.unknownPath, nil)
			resp := httptest.NewRecorder()
			proxy.ServeHTTP(resp, req)

			if resp.Code != http.StatusNotFound {
				t.Fatalf("status = %d, want 404; body = %q", resp.Code, resp.Body.String())
			}
			if !strings.Contains(resp.Body.String(), "not a registry path") {
				t.Fatalf("body = %q, want it to contain %q", resp.Body.String(), "not a registry path")
			}
		})
	}
}

// TestProxy_AlwaysEmitsNosniff guards the defence-in-depth header set
// on every proxy response — blobs, metadata, 404s, 4xx parse errors.
// A client (or misconfigured CI viewer) must not be able to MIME-sniff
// a tarball as HTML.
func TestProxy_AlwaysEmitsNosniff(t *testing.T) {
	cases := []struct {
		name       string
		setup      func(t *testing.T) (*Proxy, string)
		path       string
		wantStatus int
	}{
		{
			name: "400 malformed path",
			setup: func(t *testing.T) (*Proxy, string) {
				ups := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					t.Errorf("upstream should not be called for malformed path")
				}))
				t.Cleanup(ups.Close)
				uc, err := upstream.NewClient(ups.URL, upstreamServerClient())
				if err != nil {
					t.Fatal(err)
				}
				p, err := NewProxy(ProxyConfig{
					Adapter:    npm.NewAdapter("/npm/"),
					Upstream:   uc,
					Policy:     policy.NewEngine(policy.EngineConfig{CooldownDays: 7}, defaultTestEvaluator(t)),
					Audit:      audit.NewNoopRecorder(),
					PathPrefix: "/npm/",
					PublicURL:  "http://proxy.test",
					Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
				})
				if err != nil {
					t.Fatal(err)
				}
				return p, "/npm/"
			},
			path:       "/npm/some/random/path",
			wantStatus: http.StatusBadRequest,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := tc.setup(t)
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			rec := httptest.NewRecorder()
			p.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantStatus)
			}
			if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
			}
		})
	}
}
