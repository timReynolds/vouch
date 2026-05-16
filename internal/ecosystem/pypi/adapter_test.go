package pypi

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/timreynolds/vouch/internal/core"
)

func TestParseMetadataRequest(t *testing.T) {
	adapter := NewAdapter("/pypi/")
	req := httptest.NewRequest(http.MethodGet, "/pypi/Sample_Project/json", nil)

	got, err := adapter.ParseRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "sample-project" || got.Kind != "metadata" || got.Version != "" {
		t.Fatalf("unexpected request: %+v", got)
	}

	upstreamPath, err := adapter.UpstreamPath(*got)
	if err != nil {
		t.Fatal(err)
	}
	if upstreamPath != "pypi/sample-project/json" {
		t.Fatalf("upstream path = %q, want %q", upstreamPath, "pypi/sample-project/json")
	}
}

func TestParseMetadataRequestWithUpstreamPyPIPrefix(t *testing.T) {
	// PyPI clients that follow the legacy JSON API pattern hit
	// "<index>/pypi/<pkg>/json"; when "<index>" already ends with the
	// proxy's "/pypi/" prefix, the full path arrives as
	// "/pypi/pypi/<pkg>/json". The adapter must still recognise this as
	// a metadata request so the response gets URL-rewritten.
	adapter := NewAdapter("/pypi/")
	req := httptest.NewRequest(http.MethodGet, "/pypi/pypi/Requests/json", nil)

	got, err := adapter.ParseRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "requests" || got.Kind != core.RequestKindMetadata || got.Version != "" {
		t.Fatalf("unexpected request: %+v", got)
	}
	upstreamPath, err := adapter.UpstreamPath(*got)
	if err != nil {
		t.Fatal(err)
	}
	if upstreamPath != "pypi/requests/json" {
		t.Fatalf("upstream path = %q, want %q", upstreamPath, "pypi/requests/json")
	}
}

func TestParseVersionedMetadataRequest(t *testing.T) {
	// PyPI also exposes per-version JSON at "/pypi/<pkg>/<ver>/json".
	// When this comes through the proxy as "/pypi/pypi/<pkg>/<ver>/json"
	// the adapter must round-trip both the name and version.
	adapter := NewAdapter("/pypi/")
	req := httptest.NewRequest(http.MethodGet, "/pypi/pypi/Requests/2.34.2/json", nil)

	got, err := adapter.ParseRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "requests" || got.Kind != core.RequestKindMetadata || got.Version != "2.34.2" {
		t.Fatalf("unexpected request: %+v", got)
	}
	upstreamPath, err := adapter.UpstreamPath(*got)
	if err != nil {
		t.Fatal(err)
	}
	if upstreamPath != "pypi/requests/2.34.2/json" {
		t.Fatalf("upstream path = %q, want %q", upstreamPath, "pypi/requests/2.34.2/json")
	}
}

func TestParseSimpleMetadataRequest(t *testing.T) {
	adapter := NewAdapter("/pypi/")
	req := httptest.NewRequest(http.MethodGet, "/pypi/simple/Sample_Project/", nil)

	got, err := adapter.ParseRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "sample-project" || got.Kind != "metadata" || got.Version != "" {
		t.Fatalf("unexpected request: %+v", got)
	}

	upstreamPath, err := adapter.UpstreamPath(*got)
	if err != nil {
		t.Fatal(err)
	}
	if upstreamPath != "simple/sample-project/" {
		t.Fatalf("upstream path = %q, want %q", upstreamPath, "simple/sample-project/")
	}
}

func TestParseDistributionRequest(t *testing.T) {
	adapter := NewAdapter("/pypi/")
	req := httptest.NewRequest(http.MethodGet, "/pypi/sample-project/1.0.0/files/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl", nil)

	got, err := adapter.ParseRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "sample-project" || got.Kind != "blob" || got.Version != "1.0.0" {
		t.Fatalf("unexpected request: %+v", got)
	}

	upstreamPath, err := adapter.UpstreamPath(*got)
	if err != nil {
		t.Fatal(err)
	}
	want := "packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl"
	if upstreamPath != want {
		t.Fatalf("upstream path = %q, want %q", upstreamPath, want)
	}
}

// TestParseProvenanceRequestIsOther pins that PEP 740 Sigstore
// attestation URLs route through the proxy as kind=other rather than
// kind=blob. As blobs they tripped the cooldown gate via the
// distribution-publish-time lookup (the "filename" was "provenance" so
// no version could be matched against the packument) and the request
// 403'd with "publish time unknown" — defeating the proxy of the very
// material that's used to VERIFY artifacts.
// TestParseRequestRejectsAbsurdlyLongName pins the 214-char cap. A
// 4 KB name used to slip through to upstream and surface as 502
// "upstream fetch failed"; with the cap it's a clean 400 from the
// adapter.
func TestParseRequestRejectsAbsurdlyLongName(t *testing.T) {
	adapter := NewAdapter("/pypi/")
	req := httptest.NewRequest(http.MethodGet, "/pypi/simple/"+strings.Repeat("a", 215)+"/", nil)
	got, err := adapter.ParseRequest(req)
	if err == nil {
		t.Fatalf("expected length-cap rejection, got %+v", got)
	}
}

func TestParseProvenanceRequestIsOther(t *testing.T) {
	adapter := NewAdapter("/pypi/")
	req := httptest.NewRequest(http.MethodGet, "/pypi/requests/2.34.2/files/_external/https/pypi.org/integrity/requests/2.34.2/requests-2.34.2-py3-none-any.whl/provenance", nil)

	got, err := adapter.ParseRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("expected non-nil request")
	}
	if got.Kind != core.RequestKindOther {
		t.Fatalf("kind = %q, want %q (provenance is verification material, not a policy-gated blob)", got.Kind, core.RequestKindOther)
	}
	if got.Name != "requests" || got.Version != "2.34.2" {
		t.Fatalf("name/version = %q/%q, want requests/2.34.2", got.Name, got.Version)
	}
}

// TestParseRequestRejectsControlCharInVersion pins that control bytes
// in the PyPI version path segment surface as adapter errors (400)
// rather than slipping through to the distribution lookup and producing
// the misleading "publish time unknown" 403.
func TestParseRequestRejectsControlCharInVersion(t *testing.T) {
	adapter := NewAdapter("/pypi/")
	cases := []string{
		"/pypi/requests/2.32.5%00/files/_external/https/files.pythonhosted.org/packages/x/y.whl",
		"/pypi/requests/2.32.5%0a/files/_external/https/files.pythonhosted.org/packages/x/y.whl",
		"/pypi/requests/2.32.5%0d/files/_external/https/files.pythonhosted.org/packages/x/y.whl",
		"/pypi/requests/2.32.5%7f/files/_external/https/files.pythonhosted.org/packages/x/y.whl",
	}
	for _, path := range cases {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			got, err := adapter.ParseRequest(req)
			if err == nil {
				t.Fatalf("expected control-char rejection, got %+v", got)
			}
		})
	}
}

func TestParseCoreMetadataRequest(t *testing.T) {
	adapter := NewAdapter("/pypi/")
	req := httptest.NewRequest(http.MethodGet, "/pypi/sample-project/1.0.0/files/_external/https/files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl.metadata", nil)

	got, err := adapter.ParseRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if got.Kind != "blob" {
		t.Fatalf(".metadata sidecar should parse as a blob, got %q", got.Kind)
	}
	if got.Name != "sample-project" || got.Version != "1.0.0" {
		t.Fatalf("unexpected request: %+v", got)
	}
}

func TestMetadataRequestForCoreMetadataRoutesToSimpleJSON(t *testing.T) {
	adapter := NewAdapter("/pypi/")
	blob := &core.PackageRequest{
		Ecosystem: "pypi",
		Name:      "sample-project",
		Version:   "1.0.0",
		Kind:      core.RequestKindBlob,
		Method:    http.MethodGet,
		Path:      "/pypi/sample-project/1.0.0/files/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl.metadata",
	}

	metaReq, err := adapter.MetadataRequest(*blob)
	if err != nil {
		t.Fatal(err)
	}
	if metaReq == nil {
		t.Fatalf(".metadata blob should produce a metadata request")
	}
	if metaReq.Accept != "application/vnd.pypi.simple.v1+json" {
		t.Fatalf("metadata Accept = %q, want PEP 691 JSON form", metaReq.Accept)
	}
	wantPath := "/pypi/_simple-json/sample-project/"
	if metaReq.Path != wantPath {
		t.Fatalf("metadata Path = %q, want %q", metaReq.Path, wantPath)
	}

	upstream, err := adapter.UpstreamPath(*metaReq)
	if err != nil {
		t.Fatal(err)
	}
	if upstream != "simple/sample-project/" {
		t.Fatalf("upstream path = %q, want %q", upstream, "simple/sample-project/")
	}
}

func TestMetadataRequestForWheelKeepsLegacyJSONPath(t *testing.T) {
	adapter := NewAdapter("/pypi/")
	blob := &core.PackageRequest{
		Ecosystem: "pypi",
		Name:      "sample-project",
		Version:   "1.0.0",
		Kind:      core.RequestKindBlob,
		Method:    http.MethodGet,
		Path:      "/pypi/sample-project/1.0.0/files/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl",
	}

	metaReq, err := adapter.MetadataRequest(*blob)
	if err != nil {
		t.Fatal(err)
	}
	if metaReq == nil {
		t.Fatalf("wheel blob should produce a metadata request")
	}
	if metaReq.Accept != "" {
		t.Fatalf("wheel metadata should not override Accept, got %q", metaReq.Accept)
	}
	if metaReq.Path != "/pypi/sample-project/json" {
		t.Fatalf("metadata Path = %q, want /pypi/sample-project/json", metaReq.Path)
	}
	upstream, err := adapter.UpstreamPath(*metaReq)
	if err != nil {
		t.Fatal(err)
	}
	if upstream != "pypi/sample-project/json" {
		t.Fatalf("upstream path = %q, want pypi/sample-project/json", upstream)
	}
}

func TestParseExternalDistributionRequest(t *testing.T) {
	adapter := NewAdapter("/pypi/")
	req := httptest.NewRequest(http.MethodGet, "/pypi/sample-project/1.0.0/files/_external/https/files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl?download=1", nil)

	got, err := adapter.ParseRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "sample-project" || got.Kind != "blob" || got.Version != "1.0.0" {
		t.Fatalf("unexpected request: %+v", got)
	}

	upstreamPath, err := adapter.UpstreamPath(*got)
	if err != nil {
		t.Fatal(err)
	}
	want := "https://files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl?download=1"
	if upstreamPath != want {
		t.Fatalf("upstream path = %q, want %q", upstreamPath, want)
	}
}

// TestSerializeResponse_HonoursConditional exercises the new conditional-request
// path end-to-end: a second request carrying an If-None-Match that matches the
// first response's ETag must return 304 with no body.
func TestSerializeResponse_HonoursConditional(t *testing.T) {
	adapter := NewAdapter("/pypi/")
	body := []byte("wheel-bytes")
	artifact := &core.Artifact{
		Request: core.PackageRequest{
			Kind:   core.RequestKindBlob,
			Method: http.MethodGet,
			Path:   "/pypi/packages/py3/s/sample/sample-1.0.0-py3-none-any.whl",
		},
		Body:        body,
		SizeBytes:   int64(len(body)),
		StatusCode:  http.StatusOK,
		ContentType: "application/octet-stream",
		SHA256:      hexSHA256(body),
		Headers:     http.Header{},
	}

	rec1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodGet, "/pypi/packages/py3/s/sample/sample-1.0.0-py3-none-any.whl", nil)
	if err := adapter.SerializeResponse(rec1, req1, artifact); err != nil {
		t.Fatal(err)
	}
	if rec1.Code != http.StatusOK {
		t.Fatalf("first request status = %d, want 200", rec1.Code)
	}
	etag := rec1.Header().Get("ETag")
	if etag == "" {
		t.Fatalf("first request ETag header missing")
	}

	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/pypi/packages/py3/s/sample/sample-1.0.0-py3-none-any.whl", nil)
	req2.Header.Set("If-None-Match", etag)
	if err := adapter.SerializeResponse(rec2, req2, artifact); err != nil {
		t.Fatal(err)
	}
	if rec2.Code != http.StatusNotModified {
		t.Fatalf("conditional GET status = %d, want 304", rec2.Code)
	}
	if rec2.Body.Len() != 0 {
		t.Fatalf("conditional GET body = %q, want empty", rec2.Body.String())
	}
}

func hexSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestSimplePageContentNegotiation(t *testing.T) {
	adapter := NewAdapter("/pypi/")

	cases := []struct {
		name       string
		accept     string
		wantAccept string
	}{
		{name: "no-accept", accept: "", wantAccept: ""},
		{name: "html", accept: "text/html", wantAccept: ""},
		{name: "pep-691-v1-json", accept: "application/vnd.pypi.simple.v1+json", wantAccept: "application/vnd.pypi.simple.v1+json"},
		{name: "pep-691-latest-json", accept: "application/vnd.pypi.simple.latest+json", wantAccept: "application/vnd.pypi.simple.v1+json"},
		{name: "multi-accept-with-json", accept: "application/vnd.pypi.simple.v1+json, text/html;q=0.5", wantAccept: "application/vnd.pypi.simple.v1+json"},
		{name: "json-with-quality", accept: "application/vnd.pypi.simple.v1+json;q=1.0", wantAccept: "application/vnd.pypi.simple.v1+json"},
		{name: "html-only", accept: "text/html, application/xhtml+xml", wantAccept: ""},
		// RFC 7231 §5.3.2: honor the client's quality-value preference.
		// Default to HTML on ties to match upstream pypi.org behaviour.
		{name: "html-preferred-over-json", accept: "text/html;q=1.0, application/vnd.pypi.simple.v1+json;q=0.5", wantAccept: ""},
		{name: "tied-q-prefers-html", accept: "text/html, application/vnd.pypi.simple.v1+json", wantAccept: ""},
		{name: "json-higher-q-wins", accept: "text/html;q=0.5, application/vnd.pypi.simple.v1+json;q=0.9", wantAccept: "application/vnd.pypi.simple.v1+json"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/pypi/simple/requests/", nil)
			if tc.accept != "" {
				req.Header.Set("Accept", tc.accept)
			}
			got, err := adapter.ParseRequest(req)
			if err != nil {
				t.Fatal(err)
			}
			if got == nil {
				t.Fatal("ParseRequest returned nil")
			}
			if got.Accept != tc.wantAccept {
				t.Fatalf("req.Accept = %q, want %q", got.Accept, tc.wantAccept)
			}
			upstream, err := adapter.UpstreamPath(*got)
			if err != nil {
				t.Fatal(err)
			}
			// UpstreamPath does not change for JSON Simple — content
			// negotiation is via the Accept header, not the URL.
			if upstream != "simple/requests/" {
				t.Fatalf("upstream path = %q, want simple/requests/", upstream)
			}
		})
	}
}

func TestRewriteMetadata_SimpleJSONResponse(t *testing.T) {
	adapter := NewAdapter("/pypi/")
	body := []byte(`{
		"meta": {"api-version": "1.0"},
		"name": "sample-project",
		"files": [{
			"filename": "sample_project-1.0.0-py3-none-any.whl",
			"url": "https://files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl",
			"hashes": {"sha256": "abc"}
		}]
	}`)
	artifact := &core.Artifact{
		Request: core.PackageRequest{
			Ecosystem: "pypi",
			Name:      "sample-project",
			Kind:      core.RequestKindMetadata,
			Method:    http.MethodGet,
			Path:      "/pypi/simple/sample-project/",
			Accept:    "application/vnd.pypi.simple.v1+json",
		},
		ContentType: "application/vnd.pypi.simple.v1+json",
		Body:        body,
		SizeBytes:   int64(len(body)),
		StatusCode:  http.StatusOK,
		Headers:     http.Header{},
	}

	if err := adapter.RewriteMetadata(artifact, "http://proxy.local"); err != nil {
		t.Fatal(err)
	}
	if artifact.ContentType != "application/vnd.pypi.simple.v1+json" {
		t.Fatalf("ContentType = %q, want application/vnd.pypi.simple.v1+json", artifact.ContentType)
	}
	if !bytes.Contains(artifact.Body, []byte("http://proxy.local/pypi/sample-project/1.0.0/files/_external/https/files.pythonhosted.org/")) {
		t.Fatalf("rewritten body missing proxied URL: %s", artifact.Body)
	}
}

func TestSimpleJSONEndToEnd(t *testing.T) {
	// End-to-end: an upstream that returns PEP 691 JSON for a simple page
	// gets parsed, URL-rewritten, and returned with the correct
	// Content-Type when the client asks for JSON.
	upstreamJSON := `{
		"meta": {"api-version": "1.0"},
		"name": "sample-project",
		"files": [{
			"filename": "sample_project-1.0.0-py3-none-any.whl",
			"url": "https://files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl",
			"hashes": {"sha256": "abc"},
			"yanked": false,
			"requires-python": ">=3.8"
		}]
	}`

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Accept"); got != "application/vnd.pypi.simple.v1+json" {
			t.Errorf("upstream received Accept = %q, want application/vnd.pypi.simple.v1+json", got)
		}
		if r.URL.Path != "/simple/sample-project/" {
			t.Errorf("upstream received path = %q, want /simple/sample-project/", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(upstreamJSON))
	}))
	t.Cleanup(upstream.Close)

	adapter := NewAdapter("/pypi/")
	clientReq := httptest.NewRequest(http.MethodGet, "/pypi/simple/sample-project/", nil)
	clientReq.Header.Set("Accept", "application/vnd.pypi.simple.v1+json")

	parsed, err := adapter.ParseRequest(clientReq)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Accept != "application/vnd.pypi.simple.v1+json" {
		t.Fatalf("parsed.Accept = %q, want json", parsed.Accept)
	}

	// Manually drive the upstream fetch the same way internal/upstream.Client does.
	upstreamPath, err := adapter.UpstreamPath(*parsed)
	if err != nil {
		t.Fatal(err)
	}
	httpReq, err := http.NewRequest(http.MethodGet, upstream.URL+"/"+upstreamPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	httpReq.Header.Set("Accept", parsed.Accept)
	resp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	respBody := make([]byte, resp.ContentLength)
	_, _ = resp.Body.Read(respBody)

	artifact := &core.Artifact{
		Request:     *parsed,
		StatusCode:  resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Body:        respBody,
		SizeBytes:   int64(len(respBody)),
		Headers:     http.Header{},
	}
	if err := adapter.RewriteMetadata(artifact, "http://proxy.local"); err != nil {
		t.Fatal(err)
	}
	if artifact.ContentType != "application/vnd.pypi.simple.v1+json" {
		t.Fatalf("rewritten ContentType = %q, want JSON", artifact.ContentType)
	}
	if !bytes.Contains(artifact.Body, []byte("http://proxy.local/pypi/sample-project/1.0.0/files/_external/https/files.pythonhosted.org/")) {
		t.Fatalf("rewritten body missing proxied URL: %s", artifact.Body)
	}
	// Hashes and yanked must survive the round trip.
	if !bytes.Contains(artifact.Body, []byte(`"sha256":"abc"`)) {
		t.Fatalf("rewritten body missing hashes: %s", artifact.Body)
	}
	if !bytes.Contains(artifact.Body, []byte(`"yanked":false`)) {
		t.Fatalf("rewritten body missing yanked: %s", artifact.Body)
	}
}

// TestParseRequest_RejectsUnknownPaths locks in the registry-only allowlist:
// paths under /pypi/ that don't match a known PyPI URL shape return
// (nil, nil) so the proxy serves 404 rather than forwarding upstream's HTML.
// The bare /pypi/simple/ root index is also rejected — it's 41 MB and pip/uv
// never fetch it in normal use.
func TestParseRequest_RejectsUnknownPaths(t *testing.T) {
	adapter := NewAdapter("/pypi/")
	cases := []struct {
		name    string
		path    string
		wantNil bool
	}{
		{name: "bare ecosystem root", path: "/pypi/", wantNil: true},
		{name: "bare ecosystem root no slash", path: "/pypi", wantNil: true},
		{name: "homepage path", path: "/pypi/about", wantNil: true},
		{name: "random gibberish", path: "/pypi/foo/bar/baz/qux/quux", wantNil: true},
		{name: "simple root index", path: "/pypi/simple/", wantNil: true},
		{name: "simple root index no slash", path: "/pypi/simple", wantNil: true},
		{name: "simple with sub-path", path: "/pypi/simple/foo/bar/", wantNil: true},
		{name: "valid simple metadata", path: "/pypi/simple/requests/", wantNil: false},
		{name: "valid legacy json metadata", path: "/pypi/requests/json", wantNil: false},
		{name: "valid versioned json metadata", path: "/pypi/pypi/requests/2.34.2/json", wantNil: false},
		{name: "valid packages blob", path: "/pypi/packages/py3/r/requests/requests-2.34.2-py3-none-any.whl", wantNil: false},
		{name: "valid external files blob", path: "/pypi/requests/2.34.2/files/_external/https/files.pythonhosted.org/packages/py3/r/requests/requests-2.34.2-py3-none-any.whl", wantNil: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			got, err := adapter.ParseRequest(req)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.wantNil {
				if got != nil {
					t.Fatalf("expected nil, got %+v", got)
				}
				return
			}
			if got == nil {
				t.Fatalf("expected request, got nil")
			}
		})
	}
}

func TestRewriteMetadata_SimpleHTMLResponseUnchangedBehavior(t *testing.T) {
	// When the upstream Content-Type is HTML, even if Accept was JSON,
	// we should still fall back to the HTML rewriter so the client gets
	// something parseable.
	adapter := NewAdapter("/pypi/")
	body := []byte(`<!DOCTYPE html><html><body>
<a href="https://files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl#sha256=abc">sample_project-1.0.0-py3-none-any.whl</a>
</body></html>`)
	artifact := &core.Artifact{
		Request: core.PackageRequest{
			Ecosystem: "pypi",
			Name:      "sample-project",
			Kind:      core.RequestKindMetadata,
			Method:    http.MethodGet,
			Path:      "/pypi/simple/sample-project/",
		},
		ContentType: "text/html; charset=utf-8",
		Body:        body,
		SizeBytes:   int64(len(body)),
		StatusCode:  http.StatusOK,
		Headers:     http.Header{},
	}
	if err := adapter.RewriteMetadata(artifact, "http://proxy.local"); err != nil {
		t.Fatal(err)
	}
	if artifact.ContentType != "text/html; charset=utf-8" {
		t.Fatalf("HTML response ContentType = %q, want text/html; charset=utf-8", artifact.ContentType)
	}
	if !bytes.Contains(artifact.Body, []byte("http://proxy.local/pypi/sample-project/1.0.0/files/_external/https/files.pythonhosted.org/")) {
		t.Fatalf("HTML response missing rewritten URL: %s", artifact.Body)
	}
}
