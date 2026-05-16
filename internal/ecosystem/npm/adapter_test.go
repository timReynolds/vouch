package npm

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/timreynolds/vouch/internal/core"
)

func TestParseMetadataRequest(t *testing.T) {
	adapter := NewAdapter("/npm/")
	req := httptest.NewRequest(http.MethodGet, "/npm/left-pad", nil)

	got, err := adapter.ParseRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "left-pad" || got.Kind != "metadata" || got.Version != "" {
		t.Fatalf("unexpected request: %+v", got)
	}
}

func TestParseScopedTarballRequest(t *testing.T) {
	adapter := NewAdapter("/npm/")
	req := httptest.NewRequest(http.MethodGet, "/npm/@types/node/-/node-20.0.0.tgz", nil)

	got, err := adapter.ParseRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "@types/node" || got.Kind != "blob" || got.Version != "20.0.0" {
		t.Fatalf("unexpected request: %+v", got)
	}
}

// TestParseTarballRejectsMalformedFilenames pins the contract that
// tarball paths whose filename either uses a non-.tgz extension or
// carries a non-numeric "version" surface as Version="" so the proxy
// short-circuits with 400 "missing package name or version" instead of
// proxying upstream and emitting the misleading 403 "publish time
// unknown" the policy gate would otherwise produce.
func TestParseTarballRejectsMalformedFilenames(t *testing.T) {
	adapter := NewAdapter("/npm/")
	cases := []struct {
		name string
		path string
	}{
		{name: "wrong extension .tar.gz", path: "/npm/lodash/-/lodash-4.17.21.tar.gz"},
		{name: "wrong extension .zip", path: "/npm/lodash/-/lodash-4.17.21.zip"},
		{name: "missing extension", path: "/npm/lodash/-/lodash-4.17.21"},
		{name: "non-numeric version suffix", path: "/npm/lodash/-/lodash-malicious.tgz"},
		{name: "alphabetic version", path: "/npm/lodash/-/lodash-foo.tgz"},
		// Control characters in the version segment must surface as an
		// empty version (-> 400 missing) instead of slipping through to
		// the cooldown gate and emitting 403 "publish time unknown".
		{name: "NUL in version", path: "/npm/lodash/-/lodash-1.0.0%00.tgz"},
		{name: "LF in version", path: "/npm/lodash/-/lodash-1.0.0%0a.tgz"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			got, err := adapter.ParseRequest(req)
			if err != nil {
				t.Fatalf("unexpected parse error: %v", err)
			}
			if got == nil {
				t.Fatal("expected non-nil PackageRequest")
			}
			if got.Kind != core.RequestKindBlob {
				t.Fatalf("kind = %q, want blob", got.Kind)
			}
			if got.Version != "" {
				t.Fatalf("version = %q, want empty (malformed filename should yield no version)", got.Version)
			}
		})
	}
}

// TestSerializeResponse_HonoursConditional exercises the new conditional-request
// path end-to-end: a second request carrying an If-None-Match that matches the
// first response's ETag must return 304 with no body.
func TestSerializeResponse_HonoursConditional(t *testing.T) {
	adapter := NewAdapter("/npm/")
	body := []byte("tarball-bytes")
	artifact := &core.Artifact{
		Request: core.PackageRequest{
			Kind:   core.RequestKindBlob,
			Method: http.MethodGet,
			Path:   "/npm/left-pad/-/left-pad-1.3.0.tgz",
		},
		Body:        body,
		SizeBytes:   int64(len(body)),
		StatusCode:  http.StatusOK,
		ContentType: "application/octet-stream",
		SHA256:      hexSHA256(body),
		Headers:     http.Header{},
	}

	rec1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodGet, "/npm/left-pad/-/left-pad-1.3.0.tgz", nil)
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
	req2 := httptest.NewRequest(http.MethodGet, "/npm/left-pad/-/left-pad-1.3.0.tgz", nil)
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

// TestParseRequest_RejectsUnknownPaths locks in the registry-only allowlist:
// paths under /npm/ that don't match a packument or tarball shape return
// (nil, nil) so the proxy serves 404 rather than forwarding upstream's HTML.
func TestParseRequest_RejectsUnknownPaths(t *testing.T) {
	adapter := NewAdapter("/npm/")
	cases := []struct {
		name      string
		path      string
		wantNil   bool
		wantError bool
	}{
		{name: "bare ecosystem root", path: "/npm/", wantNil: true},
		{name: "bare ecosystem root no slash", path: "/npm", wantNil: true},
		{name: "valid packument", path: "/npm/left-pad", wantNil: false},
		{name: "valid scoped packument", path: "/npm/@types/node", wantNil: false},
		{name: "valid tarball", path: "/npm/left-pad/-/left-pad-1.0.0.tgz", wantNil: false},
		{name: "valid scoped tarball", path: "/npm/@types/node/-/node-20.0.0.tgz", wantNil: false},
		// Multi-segment paths must not slip through as a "package name"
		// containing slashes — upstream npm registry would reject those
		// with 405 and we'd be making a needless upstream call.
		{name: "unscoped name with slashes", path: "/npm/foo/random/path", wantError: true},
		{name: "unscoped name with single slash", path: "/npm/foo/bar", wantError: true},
		{name: "scoped with extra slash", path: "/npm/@scope/pkg/extra", wantError: true},
		// Control characters in the name must be rejected before they
		// reach the upstream HTTP client. %00 used to surface as a 502
		// because net/http refuses to transport URLs containing NUL.
		{name: "NUL byte in name", path: "/npm/lodash%00", wantError: true},
		{name: "LF in name", path: "/npm/lodash%0aevil", wantError: true},
		{name: "CR in name", path: "/npm/lodash%0devil", wantError: true},
		{name: "DEL in name", path: "/npm/lodash%7f", wantError: true},
		// npm's validate-npm-package-name caps names at 214 chars. A 4 KB
		// name used to slip past validation, hit upstream, and surface as
		// a 502 — reject it at parse time so the response is a clean 400.
		{name: "absurdly long name", path: "/npm/" + strings.Repeat("a", 215), wantError: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			got, err := adapter.ParseRequest(req)
			if tc.wantError {
				if err == nil {
					t.Fatalf("expected error, got request %+v", got)
				}
				return
			}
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
