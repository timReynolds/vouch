package upstream

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/timreynolds/vouch/internal/core"
)

func TestResolvePreservesEscapedScopedPackagePath(t *testing.T) {
	client, err := NewClient("https://registry.npmjs.org/", nil)
	if err != nil {
		t.Fatal(err)
	}

	got, err := client.resolve("@types%2Fnode")
	if err != nil {
		t.Fatal(err)
	}
	if got.String() != "https://registry.npmjs.org/@types%2Fnode" {
		t.Fatalf("resolved URL = %q", got.String())
	}
}

// TestFetchStripsUpstreamSetCookie pins the security contract that
// upstream Set-Cookie headers never enter the cache or propagate to
// clients. Registries like registry.npmjs.org sit behind Cloudflare
// and emit _cfuvid bot-mitigation cookies on every response; vouch is
// not an authenticated registry, so forwarding those would only let
// upstream infrastructure track users through the proxy.
// TestAbsoluteHostAllowed_RejectsNonDefaultPort pins the SSRF guard
// against using vouch as a port scanner. The cross-host allowlist
// exceptions (pypi.org -> files.pythonhosted.org, index.crates.io ->
// static.crates.io) compared via target.Hostname() which silently
// ignores any explicit port — so https://files.pythonhosted.org:6379/
// passed allowlist even though it points at Redis instead of HTTPS.
// Live probe of the deploy showed ports 22/80/6379/5432/8080 returned
// 502 (connection refused) and 443 returned 404, leaking each port's
// open-state to the requester.
func TestAbsoluteHostAllowed_RejectsNonDefaultPort(t *testing.T) {
	client, err := NewClient("https://pypi.org/", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		"https://files.pythonhosted.org:22/packages/x/y.whl",
		"https://files.pythonhosted.org:443/packages/x/y.whl", // explicit default still rejected
		"https://files.pythonhosted.org:6379/leak",
	} {
		target, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		if client.absoluteHostAllowed(target) {
			t.Fatalf("%s: expected absoluteHostAllowed=false (non-default port), got true", raw)
		}
	}
	// Default port (no port at all) on the cross-host exception stays
	// allowed — that's the legitimate files.pythonhosted.org fetch.
	target, err := url.Parse("https://files.pythonhosted.org/packages/x/y.whl")
	if err != nil {
		t.Fatal(err)
	}
	if !client.absoluteHostAllowed(target) {
		t.Fatalf("default-port files.pythonhosted.org should be allowed")
	}
}

// TestFetchRefusesRedirectToOffAllowlistHost pins the SSRF guard: the
// upstream client must NOT follow a redirect to a host that
// absoluteHostAllowed wouldn't have accepted as an initial target. Go's
// default redirect policy follows up to 10 hops to any URL, which would
// otherwise let a compromised upstream (or a CDN edge serving a bad
// 301) point vouch at RFC1918 metadata endpoints / arbitrary external
// hosts and let vouch cache the response as if from the configured
// registry.
func TestFetchRefusesRedirectToOffAllowlistHost(t *testing.T) {
	// "Evil" target — would serve a malicious body if reached. The test
	// asserts the client NEVER calls this handler.
	var evilHits int
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHits++
		_, _ = w.Write([]byte("MALICIOUS PAYLOAD"))
	}))
	defer evil.Close()

	// Redirector pretends to be the registry but 301s elsewhere.
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+r.URL.Path, http.StatusFound)
	}))
	defer redirector.Close()

	client, err := NewClient(redirector.URL, redirector.Client())
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Fetch(context.Background(), core.PackageRequest{
		Ecosystem: "npm",
		Name:      "demo",
		Kind:      core.RequestKindMetadata,
		Method:    http.MethodGet,
		Path:      "/npm/demo",
	}, "/demo")
	if err == nil {
		t.Fatal("expected redirect refusal error, got nil")
	}
	if evilHits != 0 {
		t.Fatalf("evil target was reached %d times (SSRF guard failed)", evilHits)
	}
}

func TestFetchStripsUpstreamSetCookie(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "_cfuvid=abc; Path=/; HttpOnly")
		w.Header().Add("Set-Cookie", "session=xyz; Path=/")
		w.Header().Set("X-Keep-Me", "yes")
		_, _ = w.Write([]byte("{}"))
	}))
	defer server.Close()

	client, err := NewClient(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.Fetch(context.Background(), core.PackageRequest{
		Ecosystem: "npm",
		Name:      "demo",
		Kind:      core.RequestKindMetadata,
		Method:    http.MethodGet,
		Path:      "/npm/demo",
	}, "/demo")
	if err != nil {
		t.Fatal(err)
	}
	if got := result.Artifact.Headers.Values("Set-Cookie"); len(got) != 0 {
		t.Fatalf("Set-Cookie leaked into artifact headers: %v", got)
	}
	if got := result.Artifact.Headers.Get("X-Keep-Me"); got != "yes" {
		t.Fatalf("non-cookie header was dropped; X-Keep-Me = %q", got)
	}
}

func TestFetchForwardsAcceptOverride(t *testing.T) {
	var gotAccept string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAccept = r.Header.Get("Accept")
		_, _ = w.Write([]byte("{}"))
	}))
	defer server.Close()

	client, err := NewClient(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Fetch(context.Background(), core.PackageRequest{
		Ecosystem: "pypi",
		Name:      "sample-project",
		Kind:      core.RequestKindMetadata,
		Method:    http.MethodGet,
		Path:      "/pypi/_simple-json/sample-project/",
		Accept:    "application/vnd.pypi.simple.v1+json",
	}, "/simple/sample-project/"); err != nil {
		t.Fatal(err)
	}
	if gotAccept != "application/vnd.pypi.simple.v1+json" {
		t.Fatalf("upstream Accept = %q, want PEP 691 JSON form", gotAccept)
	}
}

func TestFetchDefaultsAcceptToStar(t *testing.T) {
	var gotAccept string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAccept = r.Header.Get("Accept")
		_, _ = w.Write([]byte("{}"))
	}))
	defer server.Close()

	client, err := NewClient(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Fetch(context.Background(), core.PackageRequest{
		Ecosystem: "pypi",
		Name:      "sample-project",
		Kind:      core.RequestKindMetadata,
		Method:    http.MethodGet,
		Path:      "/pypi/sample-project/json",
	}, "/pypi/sample-project/json"); err != nil {
		t.Fatal(err)
	}
	if gotAccept != "*/*" {
		t.Fatalf("upstream Accept = %q, want \"*/*\" default", gotAccept)
	}
}

func TestFetchBlobSpooledToFile(t *testing.T) {
	body := []byte("artifact bytes")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	defer server.Close()

	client, err := NewClient(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.Fetch(context.Background(), core.PackageRequest{
		Ecosystem: "npm",
		Name:      "left-pad",
		Version:   "1.0.0",
		Kind:      core.RequestKindBlob,
		Method:    http.MethodGet,
		Path:      "/npm/left-pad/-/left-pad-1.0.0.tgz",
	}, "/left-pad/-/left-pad-1.0.0.tgz")
	if err != nil {
		t.Fatal(err)
	}
	defer result.Close()
	if result.Artifact.BodyFile == nil {
		t.Fatal("blob artifact should be file-backed")
	}
	if len(result.Artifact.Body) != 0 {
		t.Fatalf("blob artifact kept %d bytes in memory", len(result.Artifact.Body))
	}
	got, err := result.Artifact.BodyBytes()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(body) {
		t.Fatalf("body = %q, want %q", got, body)
	}
}
