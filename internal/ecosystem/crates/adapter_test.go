package crates

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/timreynolds/vouch/internal/core"
)

// Cargo client compatibility note:
//
// Pointing cargo at this proxy requires a config block in ~/.cargo/config.toml
// of the form
//
//   [source.crates-io]
//   replace-with = "vouch-mirror"
//
//   [registries.vouch-mirror]
//   index = "sparse+https://vouch.example/crates/"
//
// The path_prefix IS the sparse-index base URL — cargo will GET
// {base}/config.json and {base}/<2>/<2>/<crate> directly off this proxy
// path. Vouch also accepts the legacy {base}/index/<2>/<2>/<crate> shape
// for back-compat with earlier vouch deploys.
//
// Vouch fetches the upstream `config.json` and rewrites its `dl` field so
// .crate downloads flow through this proxy's blob route. See
// (*Adapter).RewriteMetadata and TestRewriteConfigJSON_* below.

func TestParseRequest(t *testing.T) {
	t.Parallel()
	adapter := NewAdapter("/crates/")

	cases := []struct {
		name        string
		path        string
		wantNil     bool
		wantErr     bool
		wantName    string
		wantVersion string
		wantKind    core.RequestKind
	}{
		{
			name:     "index 4+ char name",
			path:     "/crates/index/se/rd/serde",
			wantName: "serde",
			wantKind: core.RequestKindMetadata,
		},
		{
			name:     "index 3 char name",
			path:     "/crates/index/3/a/abc",
			wantName: "abc",
			wantKind: core.RequestKindMetadata,
		},
		{
			name:     "index 2 char name",
			path:     "/crates/index/2/ab",
			wantName: "ab",
			wantKind: core.RequestKindMetadata,
		},
		{
			name:     "index 1 char name",
			path:     "/crates/index/1/a",
			wantName: "a",
			wantKind: core.RequestKindMetadata,
		},
		{
			name:     "bare sparse 4+ char name",
			path:     "/crates/se/rd/serde",
			wantName: "serde",
			wantKind: core.RequestKindMetadata,
		},
		{
			name:     "bare sparse 3 char name",
			path:     "/crates/3/a/abc",
			wantName: "abc",
			wantKind: core.RequestKindMetadata,
		},
		{
			name:     "bare sparse 2 char name",
			path:     "/crates/2/ab",
			wantName: "ab",
			wantKind: core.RequestKindMetadata,
		},
		{
			name:     "bare sparse 1 char name",
			path:     "/crates/1/a",
			wantName: "a",
			wantKind: core.RequestKindMetadata,
		},
		{
			name:     "bare sparse uppercase normalised to lower",
			path:     "/crates/Se/Rd/Serde",
			wantName: "serde",
			wantKind: core.RequestKindMetadata,
		},
		{
			name:     "legacy index config.json",
			path:     "/crates/index/config.json",
			wantName: "",
			wantKind: core.RequestKindMetadata,
		},
		{
			name:        "blob",
			path:        "/crates/blobs/serde/serde-1.0.0.crate",
			wantName:    "serde",
			wantVersion: "1.0.0",
			wantKind:    core.RequestKindBlob,
		},
		{
			name:        "blob with hyphenated crate",
			path:        "/crates/blobs/rand_core/rand_core-0.6.4.crate",
			wantName:    "rand_core",
			wantVersion: "0.6.4",
			wantKind:    core.RequestKindBlob,
		},
		{
			name:    "outside prefix",
			path:    "/other/thing",
			wantNil: true,
		},
		{
			name:    "prefix root",
			path:    "/crates/",
			wantNil: true,
		},
		{
			name:    "unknown branch",
			path:    "/crates/random/garbage",
			wantNil: true,
		},
		{
			name:    "blob missing suffix",
			path:    "/crates/blobs/serde/serde-1.0.0.tar.gz",
			wantErr: true,
		},
		{
			name:    "blob filename mismatched crate",
			path:    "/crates/blobs/serde/other-1.0.0.crate",
			wantErr: true,
		},
		{
			name:    "blob missing version segment",
			path:    "/crates/blobs/serde/serde.crate",
			wantErr: true,
		},
		{
			name:    "blob wrong segment count",
			path:    "/crates/blobs/serde",
			wantErr: true,
		},
		{
			name:    "empty index path",
			path:    "/crates/index/",
			wantErr: true,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := httptest.NewRequest(http.MethodGet, tc.path, nil)
			got, err := adapter.ParseRequest(r)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %+v", got)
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
				t.Fatal("expected non-nil request")
			}
			if got.Name != tc.wantName {
				t.Fatalf("name = %q, want %q", got.Name, tc.wantName)
			}
			if got.Version != tc.wantVersion {
				t.Fatalf("version = %q, want %q", got.Version, tc.wantVersion)
			}
			if got.Kind != tc.wantKind {
				t.Fatalf("kind = %q, want %q", got.Kind, tc.wantKind)
			}
		})
	}
}

// TestParseRequest_RejectsUnknownPaths locks in the registry-only allowlist:
// paths under /crates/ that don't match the sparse-index URL shapes return
// (nil, nil) so the proxy serves 404 rather than forwarding upstream's HTML.
func TestParseRequest_RejectsUnknownPaths(t *testing.T) {
	t.Parallel()
	adapter := NewAdapter("/crates/")
	cases := []struct {
		name    string
		path    string
		wantNil bool
	}{
		{name: "bare ecosystem root", path: "/crates/", wantNil: true},
		{name: "bare ecosystem root no slash", path: "/crates", wantNil: true},
		{name: "homepage path", path: "/crates/about", wantNil: true},
		{name: "random gibberish", path: "/crates/foo/bar/baz/qux/quux", wantNil: true},
		{name: "unknown branch", path: "/crates/random/garbage", wantNil: true},
		{name: "valid config.json", path: "/crates/config.json", wantNil: false},
		{name: "valid sparse-index path", path: "/crates/index/se/rd/serde", wantNil: false},
		{name: "valid short-name sparse-index path", path: "/crates/index/1/a", wantNil: false},
		{name: "valid bare sparse-index path", path: "/crates/se/rd/serde", wantNil: false},
		{name: "mismatched route prefix", path: "/crates/xx/yy/serde", wantNil: true},
		{name: "valid blob", path: "/crates/blobs/serde/serde-1.0.0.crate", wantNil: false},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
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

func TestUpstreamPath(t *testing.T) {
	t.Parallel()
	adapter := NewAdapter("/crates/")
	cases := []struct {
		name string
		req  core.PackageRequest
		want string
	}{
		{
			name: "metadata routes by name length",
			req: core.PackageRequest{
				Kind: core.RequestKindMetadata, Name: "serde",
			},
			want: "se/rd/serde",
		},
		{
			name: "metadata short name",
			req: core.PackageRequest{
				Kind: core.RequestKindMetadata, Name: "ab",
			},
			want: "2/ab",
		},
		{
			name: "blob points at static.crates.io",
			req: core.PackageRequest{
				Kind: core.RequestKindBlob, Name: "serde", Version: "1.0.0",
			},
			want: "https://static.crates.io/crates/serde/serde-1.0.0.crate",
		},
		{
			name: "other strips prefix",
			req: core.PackageRequest{
				Kind: core.RequestKindOther,
				Path: "/crates/whatever/x",
			},
			want: "whatever/x",
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := adapter.UpstreamPath(tc.req)
			if err != nil {
				t.Fatalf("UpstreamPath: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestMetadataRequest(t *testing.T) {
	t.Parallel()
	adapter := NewAdapter("/crates/")

	t.Run("blob produces matching index request", func(t *testing.T) {
		t.Parallel()
		got, err := adapter.MetadataRequest(core.PackageRequest{
			Kind: core.RequestKindBlob, Name: "tokio", Version: "1.0.0",
		})
		if err != nil {
			t.Fatal(err)
		}
		if got == nil {
			t.Fatal("expected non-nil request")
		}
		if got.Path != "/crates/index/to/ki/tokio" {
			t.Fatalf("path = %q", got.Path)
		}
		if got.Kind != core.RequestKindMetadata {
			t.Fatalf("kind = %q", got.Kind)
		}
	})

	t.Run("non-blob is no-op", func(t *testing.T) {
		t.Parallel()
		got, err := adapter.MetadataRequest(core.PackageRequest{Kind: core.RequestKindMetadata, Name: "x"})
		if err != nil {
			t.Fatal(err)
		}
		if got != nil {
			t.Fatalf("expected nil, got %+v", got)
		}
	})
}

// TestDistributionMetadataAgainstHTTPFixture stands up an httptest server
// that mirrors the sparse-index handler shape. We fetch the metadata body
// ourselves (the adapter itself never opens a connection) and then exercise
// DistributionMetadata on the response body, simulating the proxy flow.
func TestDistributionMetadataAgainstHTTPFixture(t *testing.T) {
	t.Parallel()
	body := `{"name":"serde","vers":"1.0.0","cksum":"aaaa11"}
{"name":"serde","vers":"1.0.1","cksum":"bbbb22"}
`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/se/rd/serde":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = io.WriteString(w, body)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	adapter := NewAdapter("/crates/")
	req := core.PackageRequest{
		Ecosystem: "crates",
		Name:      "serde",
		Version:   "1.0.1",
		Kind:      core.RequestKindBlob,
	}
	upstreamPath, err := adapter.UpstreamPath(core.PackageRequest{Kind: core.RequestKindMetadata, Name: "serde"})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get(server.URL + "/" + upstreamPath)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("upstream status = %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}

	got, err := adapter.DistributionMetadata(raw, req)
	if err != nil {
		t.Fatalf("DistributionMetadata: %v", err)
	}
	if got.Hash.SHA256 != "bbbb22" {
		t.Fatalf("sha256 = %q, want bbbb22", got.Hash.SHA256)
	}
}

func TestDistributionMetadataAgainstHTTPFixtureMissing(t *testing.T) {
	t.Parallel()
	// Upstream returns 404; the helper should treat the empty body as
	// malformed metadata so the proxy can surface a clean upstream error.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer server.Close()

	resp, err := http.Get(server.URL + "/no/su/nothing")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}

	adapter := NewAdapter("/crates/")
	_, err = adapter.DistributionMetadata(body, core.PackageRequest{
		Name: "nothing", Version: "1.0", Kind: core.RequestKindBlob,
	})
	if err == nil {
		t.Fatal("expected error parsing 404 body as metadata")
	}
	if !errors.Is(err, ErrMalformedMetadata) {
		t.Fatalf("error %v should wrap ErrMalformedMetadata", err)
	}
}

func TestRewriteMetadataNormalisesHeaders(t *testing.T) {
	t.Parallel()
	adapter := NewAdapter("/crates/")
	artifact := &core.Artifact{
		Request:     core.PackageRequest{Kind: core.RequestKindMetadata, Name: "serde"},
		Body:        []byte(`{"name":"serde","vers":"1.0.0","cksum":"abc"}` + "\n"),
		ContentType: "application/octet-stream",
		Headers: http.Header{
			"Content-Length":   []string{"99"},
			"Etag":             []string{`"x"`},
			"Content-Encoding": []string{"gzip"},
		},
	}
	if err := adapter.RewriteMetadata(artifact, "http://proxy.local"); err != nil {
		t.Fatal(err)
	}
	if artifact.ContentType != "text/plain; charset=utf-8" {
		t.Fatalf("content-type = %q", artifact.ContentType)
	}
	for _, h := range []string{"Content-Length", "Etag", "Content-Encoding"} {
		if artifact.Headers.Get(h) != "" {
			t.Fatalf("header %q should be cleared", h)
		}
	}
}

func TestRewriteMetadataSkipsBlobs(t *testing.T) {
	t.Parallel()
	adapter := NewAdapter("/crates/")
	artifact := &core.Artifact{
		Request:     core.PackageRequest{Kind: core.RequestKindBlob},
		ContentType: "application/octet-stream",
		Headers:     http.Header{"Content-Length": []string{"42"}},
	}
	if err := adapter.RewriteMetadata(artifact, ""); err != nil {
		t.Fatal(err)
	}
	if artifact.ContentType != "application/octet-stream" {
		t.Fatalf("blob content-type was mutated: %q", artifact.ContentType)
	}
}

func TestParseConfigJSONRequest(t *testing.T) {
	t.Parallel()
	adapter := NewAdapter("/crates/")
	r := httptest.NewRequest(http.MethodGet, "/crates/config.json", nil)
	got, err := adapter.ParseRequest(r)
	if err != nil {
		t.Fatalf("ParseRequest: %v", err)
	}
	if got == nil {
		t.Fatal("expected non-nil request")
	}
	if got.Kind != core.RequestKindMetadata {
		t.Fatalf("kind = %q, want %q (so RewriteMetadata is invoked)", got.Kind, core.RequestKindMetadata)
	}
	// UpstreamPath must yield the literal config.json so the proxy fetches
	// it from the upstream sparse index.
	upstream, err := adapter.UpstreamPath(*got)
	if err != nil {
		t.Fatalf("UpstreamPath: %v", err)
	}
	if upstream != "config.json" {
		t.Fatalf("UpstreamPath = %q, want %q", upstream, "config.json")
	}
}

func TestRewriteConfigJSON_RewritesDL(t *testing.T) {
	t.Parallel()
	adapter := NewAdapter("/crates/")
	artifact := &core.Artifact{
		Request: core.PackageRequest{
			Kind: core.RequestKindMetadata,
			Path: "/crates/config.json",
		},
		Body:        []byte(`{"dl": "https://static.crates.io/crates", "api": "https://crates.io"}`),
		ContentType: "application/json",
		Headers: http.Header{
			"Content-Length": []string{"66"},
		},
	}
	if err := adapter.RewriteMetadata(artifact, "https://proxy.example"); err != nil {
		t.Fatalf("RewriteMetadata: %v", err)
	}

	var out map[string]any
	if err := json.Unmarshal(artifact.Body, &out); err != nil {
		t.Fatalf("rewritten body is not valid JSON: %v", err)
	}
	dl, _ := out["dl"].(string)
	want := "https://proxy.example/crates/blobs/{crate}/{crate}-{version}.crate"
	if dl != want {
		t.Fatalf("dl = %q, want %q", dl, want)
	}
	if api, _ := out["api"].(string); api != "https://crates.io" {
		t.Fatalf("api = %q, want %q (unchanged)", api, "https://crates.io")
	}
	// Content-Length must be stripped so SerializeResponse recomputes it
	// from the rewritten body.
	if artifact.Headers.Get("Content-Length") != "" {
		t.Fatalf("Content-Length should be cleared, got %q", artifact.Headers.Get("Content-Length"))
	}
}

func TestRewriteConfigJSON_Idempotent(t *testing.T) {
	t.Parallel()
	adapter := NewAdapter("/crates/")
	artifact := &core.Artifact{
		Request: core.PackageRequest{
			Kind: core.RequestKindMetadata,
			Path: "/crates/config.json",
		},
		Body:    []byte(`{"dl":"https://static.crates.io/crates","api":"https://crates.io"}`),
		Headers: http.Header{},
	}
	if err := adapter.RewriteMetadata(artifact, "https://proxy.example"); err != nil {
		t.Fatalf("first rewrite: %v", err)
	}
	firstPass := append([]byte(nil), artifact.Body...)
	if err := adapter.RewriteMetadata(artifact, "https://proxy.example"); err != nil {
		t.Fatalf("second rewrite: %v", err)
	}
	var first, second map[string]any
	if err := json.Unmarshal(firstPass, &first); err != nil {
		t.Fatalf("first body invalid: %v", err)
	}
	if err := json.Unmarshal(artifact.Body, &second); err != nil {
		t.Fatalf("second body invalid: %v", err)
	}
	// JSON key order may shift across marshals; compare logically.
	if first["dl"] != second["dl"] {
		t.Fatalf("dl changed across runs: %v vs %v", first["dl"], second["dl"])
	}
	if first["api"] != second["api"] {
		t.Fatalf("api changed across runs: %v vs %v", first["api"], second["api"])
	}
	want := "https://proxy.example/crates/blobs/{crate}/{crate}-{version}.crate"
	if dl, _ := second["dl"].(string); dl != want {
		t.Fatalf("dl after second pass = %q, want %q", dl, want)
	}
}

func TestRewriteConfigJSON_PreservesUnknownFields(t *testing.T) {
	t.Parallel()
	adapter := NewAdapter("/crates/")
	artifact := &core.Artifact{
		Request: core.PackageRequest{
			Kind: core.RequestKindMetadata,
			Path: "/crates/config.json",
		},
		Body: []byte(`{
			"dl": "https://static.crates.io/crates",
			"api": "https://crates.io",
			"auth-required": true,
			"future-thing": {"nested": ["a", "b"]}
		}`),
		Headers: http.Header{},
	}
	if err := adapter.RewriteMetadata(artifact, "https://proxy.example"); err != nil {
		t.Fatalf("RewriteMetadata: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(artifact.Body, &out); err != nil {
		t.Fatalf("rewritten body invalid JSON: %v", err)
	}
	if got, _ := out["auth-required"].(bool); !got {
		t.Fatalf("auth-required dropped or coerced: %v", out["auth-required"])
	}
	nested, ok := out["future-thing"].(map[string]any)
	if !ok {
		t.Fatalf("future-thing dropped or wrong type: %T", out["future-thing"])
	}
	list, ok := nested["nested"].([]any)
	if !ok || len(list) != 2 {
		t.Fatalf("nested.nested malformed: %v", nested["nested"])
	}
}

func TestSerializeResponseAndError(t *testing.T) {
	t.Parallel()
	adapter := NewAdapter("/crates/")

	t.Run("response", func(t *testing.T) {
		t.Parallel()
		artifact := &core.Artifact{
			Request:     core.PackageRequest{Method: http.MethodGet, Kind: core.RequestKindMetadata},
			Body:        []byte("hello"),
			ContentType: "text/plain; charset=utf-8",
			Headers:     http.Header{},
			StatusCode:  http.StatusOK,
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/crates/index/se/rd/serde", nil)
		if err := adapter.SerializeResponse(rec, req, artifact); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d", rec.Code)
		}
		if rec.Body.String() != "hello" {
			t.Fatalf("body = %q", rec.Body.String())
		}
		if rec.Header().Get("Content-Length") != "5" {
			t.Fatalf("content-length = %q", rec.Header().Get("Content-Length"))
		}
	})

	t.Run("error", func(t *testing.T) {
		t.Parallel()
		rec := httptest.NewRecorder()
		if err := adapter.SerializeError(rec, nil, http.StatusBadGateway, "upstream down"); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("status = %d", rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "upstream down") {
			t.Fatalf("body = %q", rec.Body.String())
		}
		if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
			t.Fatalf("content-type = %q", rec.Header().Get("Content-Type"))
		}
	})
}

// TestSerializeResponse_HonoursConditional exercises the new conditional-request
// path end-to-end: a second request carrying an If-None-Match that matches the
// first response's ETag must return 304 with no body.
func TestSerializeResponse_HonoursConditional(t *testing.T) {
	adapter := NewAdapter("/crates/")
	body := []byte("crate-bytes")
	artifact := &core.Artifact{
		Request: core.PackageRequest{
			Kind:   core.RequestKindBlob,
			Method: http.MethodGet,
			Path:   "/crates/blobs/serde/serde-1.0.0.crate",
		},
		Body:        body,
		SizeBytes:   int64(len(body)),
		StatusCode:  http.StatusOK,
		ContentType: "application/octet-stream",
		SHA256:      hexSHA256(body),
		Headers:     http.Header{},
	}

	rec1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodGet, "/crates/blobs/serde/serde-1.0.0.crate", nil)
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
	req2 := httptest.NewRequest(http.MethodGet, "/crates/blobs/serde/serde-1.0.0.crate", nil)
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

// TestParseRequestRejectsAbsurdlyLongName pins the 64-char cap from
// the crates.io registry spec. A 4 KB name used to slip through and
// 502 — the cap turns it into a clean 404 (parseSparseRoute returns
// false on length-cap failure, so ParseRequest treats the path as
// "not a registry path").
func TestParseRequestRejectsAbsurdlyLongName(t *testing.T) {
	adapter := NewAdapter("/crates/")
	longName := strings.Repeat("a", 65)
	// Bare-sparse-route form: parseSparseRoute returns false on the
	// length-cap failure, so the path is treated as not-a-registry-path
	// (-> nil, nil -> 404).
	path := "/crates/aa/aa/" + longName
	req := httptest.NewRequest(http.MethodGet, path, nil)
	got, err := adapter.ParseRequest(req)
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if got != nil {
		t.Fatalf("expected nil (no registry-shape match for 65-char name), got %+v", got)
	}
	// Explicit /index/ form: validateCrateName fires directly and
	// returns an error -> 400.
	indexPath := "/crates/index/aa/aa/" + longName
	req2 := httptest.NewRequest(http.MethodGet, indexPath, nil)
	if _, err := adapter.ParseRequest(req2); err == nil {
		t.Fatalf("expected length-cap rejection from /index/ branch")
	}
}

// TestParseBlobFilenameRejectsControlCharsInVersion pins that crate
// blob filenames carrying a control or non-SemVer character in the
// version part surface as adapter errors (400) instead of slipping
// through to the policy gate and producing "publish time unknown" 403.
// SemVer accepts [A-Za-z0-9.+-_]; everything else is rejected.
func TestParseBlobFilenameRejectsControlCharsInVersion(t *testing.T) {
	t.Parallel()
	adapter := NewAdapter("/crates/")
	cases := []string{
		"/crates/blobs/serde/serde-1.0.0%00.crate",
		"/crates/blobs/serde/serde-1.0.0%0a.crate",
		"/crates/blobs/serde/serde-1.0.0%0d.crate",
		"/crates/blobs/serde/serde-1.0.0%20alpha.crate",
		"/crates/blobs/serde/serde-1.0.0%7f.crate",
	}
	for _, path := range cases {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			got, err := adapter.ParseRequest(req)
			if err == nil {
				t.Fatalf("expected version-validation error, got %+v", got)
			}
		})
	}
}
