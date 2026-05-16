package rubygems

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/timreynolds/vouch/internal/core"
)

func TestParseRequest(t *testing.T) {
	adapter := NewAdapter("/rubygems/")

	tests := []struct {
		name        string
		path        string
		wantKind    core.RequestKind
		wantName    string
		wantVersion string
		wantNil     bool
		wantErr     bool
	}{
		{
			name:     "compact index manifest",
			path:     "/rubygems/versions",
			wantKind: core.RequestKindMetadata,
		},
		{
			name:     "info for gem",
			path:     "/rubygems/info/rails",
			wantKind: core.RequestKindMetadata,
			wantName: "rails",
		},
		{
			name:        "simple gem blob",
			path:        "/rubygems/gems/rails-7.1.0.gem",
			wantKind:    core.RequestKindBlob,
			wantName:    "rails",
			wantVersion: "7.1.0",
		},
		{
			name:        "multi-hyphen gem blob",
			path:        "/rubygems/gems/multi-word-gem-1.2.3.gem",
			wantKind:    core.RequestKindBlob,
			wantName:    "multi-word-gem",
			wantVersion: "1.2.3",
		},
		{
			name:        "platform-suffixed gem blob",
			path:        "/rubygems/gems/nokogiri-1.16.0-x86_64-linux.gem",
			wantKind:    core.RequestKindBlob,
			wantName:    "nokogiri",
			wantVersion: "1.16.0-x86_64-linux",
		},
		{
			name:     "quick marshal passthrough",
			path:     "/rubygems/quick/Marshal.4.8/rails-7.1.0.gemspec.rz",
			wantKind: core.RequestKindOther,
		},
		{
			name:     "names manifest",
			path:     "/rubygems/names",
			wantKind: core.RequestKindMetadata,
		},
		{
			name:     "latest specs index",
			path:     "/rubygems/latest_specs.4.8.gz",
			wantKind: core.RequestKindMetadata,
		},
		{
			name:     "prerelease specs index",
			path:     "/rubygems/prerelease_specs.4.8.gz",
			wantKind: core.RequestKindMetadata,
		},
		{
			name:     "specs index",
			path:     "/rubygems/specs.4.8.gz",
			wantKind: core.RequestKindMetadata,
		},
		{
			name:    "root of prefix is rejected",
			path:    "/rubygems/",
			wantNil: true,
		},
		{
			name:    "outside prefix returns nil",
			path:    "/npm/foo",
			wantNil: true,
		},
		{
			name:    "info with extra segment is rejected",
			path:    "/rubygems/info/foo/bar",
			wantNil: true,
		},
		{
			name:    "gems without .gem suffix is rejected",
			path:    "/rubygems/gems/something.txt",
			wantNil: true,
		},
		{
			name:    "unknown sub-path is rejected",
			path:    "/rubygems/about",
			wantNil: true,
		},
		{
			name:    "gems with no version segment",
			path:    "/rubygems/gems/no-version-here.gem",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			got, err := adapter.ParseRequest(req)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("want error, got request %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.wantNil {
				if got != nil {
					t.Fatalf("want nil request, got %+v", got)
				}
				return
			}
			if got == nil {
				t.Fatalf("got nil request")
			}
			if got.Kind != tc.wantKind {
				t.Errorf("kind = %q, want %q", got.Kind, tc.wantKind)
			}
			if got.Name != tc.wantName {
				t.Errorf("name = %q, want %q", got.Name, tc.wantName)
			}
			if got.Version != tc.wantVersion {
				t.Errorf("version = %q, want %q", got.Version, tc.wantVersion)
			}
			if got.Ecosystem != "rubygems" {
				t.Errorf("ecosystem = %q, want %q", got.Ecosystem, "rubygems")
			}
		})
	}
}

// TestParseRequest_RejectsUnknownPaths locks in the registry-only allowlist:
// paths under /rubygems/ that don't match a known index/blob shape return
// (nil, nil) so the proxy serves 404 rather than forwarding upstream's HTML.
// Legitimate compact-index manifest paths (versions, names, latest_specs,
// quick/Marshal.4.8/...) are still accepted.
func TestParseRequest_RejectsUnknownPaths(t *testing.T) {
	adapter := NewAdapter("/rubygems/")
	cases := []struct {
		name    string
		path    string
		wantNil bool
	}{
		{name: "bare ecosystem root", path: "/rubygems/", wantNil: true},
		{name: "bare ecosystem root no slash", path: "/rubygems", wantNil: true},
		{name: "homepage path", path: "/rubygems/about", wantNil: true},
		{name: "random gibberish", path: "/rubygems/foo/bar/baz/qux/quux", wantNil: true},
		{name: "info with extra segment", path: "/rubygems/info/foo/bar", wantNil: true},
		{name: "gems without .gem suffix", path: "/rubygems/gems/something.txt", wantNil: true},
		{name: "valid info metadata", path: "/rubygems/info/rails", wantNil: false},
		{name: "valid gem blob", path: "/rubygems/gems/rails-7.1.0.gem", wantNil: false},
		{name: "valid versions manifest", path: "/rubygems/versions", wantNil: false},
		{name: "valid names manifest", path: "/rubygems/names", wantNil: false},
		{name: "valid latest_specs index", path: "/rubygems/latest_specs.4.8.gz", wantNil: false},
		{name: "valid prerelease_specs index", path: "/rubygems/prerelease_specs.4.8.gz", wantNil: false},
		{name: "valid specs index", path: "/rubygems/specs.4.8.gz", wantNil: false},
		{name: "valid quick marshal passthrough", path: "/rubygems/quick/Marshal.4.8/rails-7.1.0.gemspec.rz", wantNil: false},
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

// TestParseRequestRejectsControlChars pins that control characters in
// the gem name are rejected at parse time, before they reach the
// upstream HTTP client. NUL previously surfaced as a 502; LF/CR would
// silently embed into the upstream path.
func TestParseRequestRejectsControlChars(t *testing.T) {
	adapter := NewAdapter("/rubygems/")
	cases := []string{
		"/rubygems/info/ra%00ke",
		"/rubygems/info/ra%0ake",
		"/rubygems/info/ra%0dke",
		"/rubygems/info/rake%7f",
		"/rubygems/gems/ra%00ke-13.4.2.gem",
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

// TestParseRequestRejectsAbsurdlyLongGemName pins the 100-char cap.
// A 4 KB gem name used to slip through to index.rubygems.org and
// surface as a clean 404 only by luck; rejecting at parse time avoids
// the wasted round-trip on clearly-invalid input.
func TestParseRequestRejectsAbsurdlyLongGemName(t *testing.T) {
	adapter := NewAdapter("/rubygems/")
	longName := strings.Repeat("a", 101)
	for _, path := range []string{
		"/rubygems/info/" + longName,
		"/rubygems/gems/" + longName + "-1.0.0.gem",
	} {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			got, err := adapter.ParseRequest(req)
			if err == nil {
				t.Fatalf("expected length-cap rejection, got %+v", got)
			}
		})
	}
}

func TestUpstreamPath(t *testing.T) {
	adapter := NewAdapter("/rubygems/")
	tests := []struct {
		name string
		req  core.PackageRequest
		want string
	}{
		{
			name: "info passes through",
			req:  core.PackageRequest{Kind: core.RequestKindMetadata, Path: "/rubygems/info/rails"},
			want: "info/rails",
		},
		{
			name: "versions manifest",
			req:  core.PackageRequest{Kind: core.RequestKindMetadata, Path: "/rubygems/versions"},
			want: "versions",
		},
		{
			name: "blob passes through",
			req:  core.PackageRequest{Kind: core.RequestKindBlob, Path: "/rubygems/gems/rails-7.1.0.gem"},
			want: "gems/rails-7.1.0.gem",
		},
		{
			name: "quick passthrough",
			req:  core.PackageRequest{Kind: core.RequestKindOther, Path: "/rubygems/quick/Marshal.4.8/rails-7.1.0.gemspec.rz"},
			want: "quick/Marshal.4.8/rails-7.1.0.gemspec.rz",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := adapter.UpstreamPath(tc.req)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("upstream path = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestMetadataRequest(t *testing.T) {
	adapter := NewAdapter("/rubygems/")

	t.Run("blob returns info request", func(t *testing.T) {
		req := core.PackageRequest{
			Kind:    core.RequestKindBlob,
			Name:    "rails",
			Version: "7.1.0",
			Method:  http.MethodGet,
		}
		got, err := adapter.MetadataRequest(req)
		if err != nil {
			t.Fatal(err)
		}
		if got == nil {
			t.Fatal("expected non-nil metadata request")
		}
		if got.Path != "/rubygems/info/rails" || got.Kind != core.RequestKindMetadata || got.Name != "rails" {
			t.Fatalf("unexpected metadata request: %+v", got)
		}
	})

	t.Run("metadata request returns nil", func(t *testing.T) {
		req := core.PackageRequest{Kind: core.RequestKindMetadata, Name: "rails"}
		got, err := adapter.MetadataRequest(req)
		if err != nil {
			t.Fatal(err)
		}
		if got != nil {
			t.Fatalf("expected nil, got %+v", got)
		}
	})

	t.Run("blob without name returns nil", func(t *testing.T) {
		req := core.PackageRequest{Kind: core.RequestKindBlob, Version: "1.0.0"}
		got, err := adapter.MetadataRequest(req)
		if err != nil {
			t.Fatal(err)
		}
		if got != nil {
			t.Fatalf("expected nil, got %+v", got)
		}
	})
}

func TestDistributionMetadata(t *testing.T) {
	adapter := NewAdapter("/rubygems/")
	body := []byte("---\n" +
		"7.0.0 |checksum:aaaa1111\n" +
		"7.1.0 |checksum:BBBB2222\n")

	t.Run("happy path", func(t *testing.T) {
		req := core.PackageRequest{
			Kind:    core.RequestKindBlob,
			Name:    "rails",
			Version: "7.1.0",
		}
		got, err := adapter.DistributionMetadata(body, req)
		if err != nil {
			t.Fatal(err)
		}
		if got.Hash.SHA256 != "bbbb2222" {
			t.Errorf("SHA256 = %q, want %q", got.Hash.SHA256, "bbbb2222")
		}
		if got.NativeDigest != "sha256:bbbb2222" {
			t.Errorf("NativeDigest = %q, want %q", got.NativeDigest, "sha256:bbbb2222")
		}
		if got.PublishedAt != nil {
			t.Errorf("PublishedAt should be nil (not available in compact index), got %v", got.PublishedAt)
		}
	})

	t.Run("non-blob returns empty", func(t *testing.T) {
		req := core.PackageRequest{Kind: core.RequestKindMetadata, Name: "rails"}
		got, err := adapter.DistributionMetadata(body, req)
		if err != nil {
			t.Fatal(err)
		}
		if got.NativeDigest != "" || got.Hash.SHA256 != "" {
			t.Errorf("expected empty metadata, got %+v", got)
		}
	})

	t.Run("missing version is malformed", func(t *testing.T) {
		req := core.PackageRequest{Kind: core.RequestKindBlob, Name: "rails", Version: "9.9.9"}
		_, err := adapter.DistributionMetadata(body, req)
		if !errors.Is(err, ErrMalformedMetadata) {
			t.Fatalf("want ErrMalformedMetadata, got %v", err)
		}
	})

	t.Run("missing checksum is malformed", func(t *testing.T) {
		_, err := adapter.DistributionMetadata([]byte("1.0.0 |ruby:>= 2.5\n"), core.PackageRequest{
			Kind: core.RequestKindBlob, Name: "rails", Version: "1.0.0",
		})
		if !errors.Is(err, ErrMalformedMetadata) {
			t.Fatalf("want ErrMalformedMetadata, got %v", err)
		}
	})

	t.Run("empty body is malformed", func(t *testing.T) {
		_, err := adapter.DistributionMetadata([]byte(""), core.PackageRequest{
			Kind: core.RequestKindBlob, Name: "rails", Version: "1.0.0",
		})
		if !errors.Is(err, ErrMalformedMetadata) {
			t.Fatalf("want ErrMalformedMetadata, got %v", err)
		}
	})
}

func TestRewriteMetadata(t *testing.T) {
	adapter := NewAdapter("/rubygems/")
	originalBody := []byte("1.0.0 |checksum:abc\n")

	artifact := &core.Artifact{
		Request: core.PackageRequest{
			Kind: core.RequestKindMetadata,
			Path: "/rubygems/info/rails",
		},
		Body: originalBody,
		Headers: http.Header{
			"Content-Length":   []string{"42"},
			"Etag":             []string{"deadbeef"},
			"Content-Encoding": []string{"gzip"},
			"X-Origin":         []string{"rubygems.org"},
		},
	}
	if err := adapter.RewriteMetadata(artifact, "http://proxy.local"); err != nil {
		t.Fatal(err)
	}
	if string(artifact.Body) != string(originalBody) {
		t.Errorf("body was mutated: got %q want %q", artifact.Body, originalBody)
	}
	if artifact.ContentType != "text/plain; charset=utf-8" {
		t.Errorf("ContentType = %q", artifact.ContentType)
	}
	for _, key := range []string{"Content-Length", "Etag", "Content-Encoding"} {
		if artifact.Headers.Get(key) != "" {
			t.Errorf("header %q should be cleared, got %q", key, artifact.Headers.Get(key))
		}
	}
	if artifact.Headers.Get("X-Origin") != "rubygems.org" {
		t.Errorf("unrelated headers should pass through")
	}
}

func TestRewriteMetadataNoOpForBlob(t *testing.T) {
	adapter := NewAdapter("/rubygems/")
	artifact := &core.Artifact{
		Request: core.PackageRequest{Kind: core.RequestKindBlob},
		Body:    []byte("binary"),
		Headers: http.Header{"Content-Length": []string{"6"}},
	}
	if err := adapter.RewriteMetadata(artifact, "http://proxy.local"); err != nil {
		t.Fatal(err)
	}
	if artifact.Headers.Get("Content-Length") != "6" {
		t.Errorf("non-metadata artifact should not be touched")
	}
}

func TestSerializeError(t *testing.T) {
	adapter := NewAdapter("/rubygems/")
	rec := httptest.NewRecorder()
	if err := adapter.SerializeError(rec, nil, http.StatusForbidden, "policy denied"); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Errorf("content type = %q, want %q", ct, "text/plain; charset=utf-8")
	}
	if !strings.Contains(rec.Body.String(), "policy denied") {
		t.Errorf("body = %q, want to contain reason", rec.Body.String())
	}
}

func TestSerializeResponse(t *testing.T) {
	adapter := NewAdapter("/rubygems/")
	rec := httptest.NewRecorder()
	artifact := &core.Artifact{
		Request:     core.PackageRequest{Method: http.MethodGet, Kind: core.RequestKindMetadata},
		StatusCode:  http.StatusOK,
		ContentType: "text/plain; charset=utf-8",
		Body:        []byte("1.0.0 |checksum:abc\n"),
		Headers: http.Header{
			"X-Pass-Through":    []string{"yes"},
			"Transfer-Encoding": []string{"chunked"},
		},
	}
	req := httptest.NewRequest(http.MethodGet, "/rubygems/info/rails", nil)
	if err := adapter.SerializeResponse(rec, req, artifact); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d", rec.Code)
	}
	if rec.Header().Get("X-Pass-Through") != "yes" {
		t.Errorf("X-Pass-Through header should be forwarded")
	}
	if rec.Header().Get("Transfer-Encoding") != "" {
		t.Errorf("Transfer-Encoding should be filtered")
	}
	if rec.Header().Get("Content-Length") != "20" {
		t.Errorf("Content-Length = %q, want %q", rec.Header().Get("Content-Length"), "20")
	}
	if !strings.Contains(rec.Body.String(), "checksum:abc") {
		t.Errorf("body = %q", rec.Body.String())
	}
}

// TestSerializeResponse_HonoursConditional exercises the new conditional-request
// path end-to-end: a second request carrying an If-None-Match that matches the
// first response's ETag must return 304 with no body.
func TestSerializeResponse_HonoursConditional(t *testing.T) {
	adapter := NewAdapter("/rubygems/")
	body := []byte("gem-bytes")
	artifact := &core.Artifact{
		Request: core.PackageRequest{
			Kind:   core.RequestKindBlob,
			Method: http.MethodGet,
			Path:   "/rubygems/gems/rails-7.0.0.gem",
		},
		Body:        body,
		SizeBytes:   int64(len(body)),
		StatusCode:  http.StatusOK,
		ContentType: "application/octet-stream",
		SHA256:      hexSHA256(body),
		Headers:     http.Header{},
	}

	rec1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodGet, "/rubygems/gems/rails-7.0.0.gem", nil)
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
	req2 := httptest.NewRequest(http.MethodGet, "/rubygems/gems/rails-7.0.0.gem", nil)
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

// TestUpstreamInfoFetchE2E exercises the metadata path end-to-end against a
// hermetic httptest.Server: the test fetches `/info/<gem>` from the fake
// upstream, feeds the response body into DistributionMetadata for a known
// version, and asserts the checksum makes it through. This mirrors the
// fixture style used in pypi/adapter_test.go.
func TestUpstreamInfoFetchE2E(t *testing.T) {
	const infoBody = "---\n" +
		"1.0.0 |checksum:aaaa1111\n" +
		"1.1.0 bundler:>= 1.0|checksum:BBBB2222\n"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/info/rails":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = io.WriteString(w, infoBody)
		case "/info/missing":
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	adapter := NewAdapter("/rubygems/")

	t.Run("fetched info parses for matching version", func(t *testing.T) {
		resp, err := http.Get(srv.URL + "/info/rails")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		req := core.PackageRequest{Kind: core.RequestKindBlob, Name: "rails", Version: "1.1.0"}
		got, err := adapter.DistributionMetadata(body, req)
		if err != nil {
			t.Fatal(err)
		}
		if got.Hash.SHA256 != "bbbb2222" || got.NativeDigest != "sha256:bbbb2222" {
			t.Fatalf("unexpected metadata: %+v", got)
		}
	})

	t.Run("missing upstream surfaces empty body as malformed", func(t *testing.T) {
		resp, err := http.Get(srv.URL + "/info/missing")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("status = %d, want 404", resp.StatusCode)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		// The proxy layer would short-circuit on 404; if the adapter is
		// nonetheless handed an empty/404 body it must classify it as
		// malformed rather than fabricating a digest.
		_, err = adapter.DistributionMetadata(body, core.PackageRequest{
			Kind: core.RequestKindBlob, Name: "missing", Version: "1.0.0",
		})
		if !errors.Is(err, ErrMalformedMetadata) {
			t.Fatalf("want ErrMalformedMetadata, got %v", err)
		}
	})
}
