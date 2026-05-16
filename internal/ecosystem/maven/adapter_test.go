package maven

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/timreynolds/vouch/internal/core"
)

func TestParseRequest(t *testing.T) {
	adapter := NewAdapter("/maven/")

	tests := []struct {
		name        string
		path        string
		wantNil     bool
		wantKind    core.RequestKind
		wantName    string
		wantVersion string
	}{
		{
			name:        "pom is metadata",
			path:        "/maven/com/example/foo/1.2.3/foo-1.2.3.pom",
			wantKind:    core.RequestKindMetadata,
			wantName:    "com.example:foo",
			wantVersion: "1.2.3",
		},
		{
			name:        "maven-metadata.xml is metadata",
			path:        "/maven/com/example/foo/maven-metadata.xml",
			wantKind:    core.RequestKindMetadata,
			wantName:    "com.example:foo",
			wantVersion: "",
		},
		{
			name:        "jar is blob",
			path:        "/maven/com/example/foo/1.2.3/foo-1.2.3.jar",
			wantKind:    core.RequestKindBlob,
			wantName:    "com.example:foo",
			wantVersion: "1.2.3",
		},
		{
			name:        "sha256 sidecar is metadata",
			path:        "/maven/com/example/foo/1.2.3/foo-1.2.3.jar.sha256",
			wantKind:    core.RequestKindMetadata,
			wantName:    "com.example:foo",
			wantVersion: "1.2.3",
		},
		{
			name:        "sha1 sidecar is metadata",
			path:        "/maven/com/example/foo/1.2.3/foo-1.2.3.jar.sha1",
			wantKind:    core.RequestKindMetadata,
			wantName:    "com.example:foo",
			wantVersion: "1.2.3",
		},
		{
			name:        "asc signature is metadata",
			path:        "/maven/com/example/foo/1.2.3/foo-1.2.3.jar.asc",
			wantKind:    core.RequestKindMetadata,
			wantName:    "com.example:foo",
			wantVersion: "1.2.3",
		},
		{
			name:        "module file is blob",
			path:        "/maven/com/example/foo/1.2.3/foo-1.2.3.module",
			wantKind:    core.RequestKindBlob,
			wantName:    "com.example:foo",
			wantVersion: "1.2.3",
		},
		{
			name:    "outside prefix returns nil",
			path:    "/other/com/example/foo/1.2.3/foo-1.2.3.jar",
			wantNil: true,
		},
		{
			name:    "unknown extension is rejected",
			path:    "/maven/com/example/foo/1.2.3/foo-1.2.3.txt",
			wantNil: true,
		},
		{
			name:        "deeply nested group",
			path:        "/maven/org/apache/commons/commons-lang3/3.12.0/commons-lang3-3.12.0.jar",
			wantKind:    core.RequestKindBlob,
			wantName:    "org.apache.commons:commons-lang3",
			wantVersion: "3.12.0",
		},
		{
			name:    "too-short path is rejected",
			path:    "/maven/foo.pom",
			wantNil: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			got, err := adapter.ParseRequest(req)
			if err != nil {
				t.Fatalf("ParseRequest error: %v", err)
			}
			if tc.wantNil {
				if got != nil {
					t.Fatalf("expected nil request, got %+v", got)
				}
				return
			}
			if got == nil {
				t.Fatalf("expected request, got nil")
			}
			if got.Kind != tc.wantKind {
				t.Fatalf("kind = %q, want %q", got.Kind, tc.wantKind)
			}
			if got.Name != tc.wantName {
				t.Fatalf("name = %q, want %q", got.Name, tc.wantName)
			}
			if got.Version != tc.wantVersion {
				t.Fatalf("version = %q, want %q", got.Version, tc.wantVersion)
			}
		})
	}
}

// TestParseRequest_RejectsUnknownPaths locks in the registry-only allowlist:
// paths under /maven/ that don't conform to the Maven repository layout
// return (nil, nil) so the proxy serves 404 rather than forwarding upstream's
// HTML.
func TestParseRequest_RejectsUnknownPaths(t *testing.T) {
	adapter := NewAdapter("/maven/")
	cases := []struct {
		name    string
		path    string
		wantNil bool
	}{
		{name: "bare ecosystem root", path: "/maven/", wantNil: true},
		{name: "bare ecosystem root no slash", path: "/maven", wantNil: true},
		{name: "homepage path", path: "/maven/about", wantNil: true},
		{name: "random gibberish", path: "/maven/foo/bar/baz/qux/quux", wantNil: true},
		{name: "unknown extension", path: "/maven/com/example/foo/1.2.3/foo-1.2.3.txt", wantNil: true},
		{name: "too-short path", path: "/maven/foo.pom", wantNil: true},
		{name: "valid jar blob", path: "/maven/com/example/foo/1.2.3/foo-1.2.3.jar", wantNil: false},
		{name: "valid pom metadata", path: "/maven/com/example/foo/1.2.3/foo-1.2.3.pom", wantNil: false},
		{name: "valid maven-metadata.xml", path: "/maven/com/example/foo/maven-metadata.xml", wantNil: false},
		{name: "valid sha1 sidecar", path: "/maven/com/example/foo/1.2.3/foo-1.2.3.jar.sha1", wantNil: false},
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
// the path are rejected at parse time, before they reach the upstream
// HTTP client. A NUL byte previously surfaced as 502 (net/http refuses
// URLs containing NUL); LF/CR would silently embed into the upstream
// coordinate.
func TestParseRequestRejectsControlChars(t *testing.T) {
	adapter := NewAdapter("/maven/")
	cases := []string{
		"/maven/org%00/slf4j/slf4j-api/1.7.36/slf4j-api-1.7.36.jar",
		"/maven/org/slf4j%0a/slf4j-api/1.7.36/slf4j-api-1.7.36.jar",
		"/maven/org/slf4j/slf4j-api%0d/1.7.36/slf4j-api-1.7.36.jar",
		"/maven/org/slf4j/slf4j-api/1.7.36/slf4j-api-1.7.36.jar%7f",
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

// TestParseRequestRejectsAbsurdlyLongPath pins the 512-char tail cap.
// A 1 KB+ groupId used to slip through and 502 — the cap turns it
// into a clean 400 with no upstream call.
func TestParseRequestRejectsAbsurdlyLongPath(t *testing.T) {
	adapter := NewAdapter("/maven/")
	path := "/maven/" + strings.Repeat("a", 600) + "/lib/1.0.0/lib-1.0.0.jar"
	req := httptest.NewRequest(http.MethodGet, path, nil)
	got, err := adapter.ParseRequest(req)
	if err == nil {
		t.Fatalf("expected length-cap rejection, got %+v", got)
	}
}

func TestParseRequestEmptyTail(t *testing.T) {
	adapter := NewAdapter("/maven/")
	req := httptest.NewRequest(http.MethodGet, "/maven/", nil)
	got, err := adapter.ParseRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Fatalf("bare /maven/ should be rejected (nil), got %+v", got)
	}
}

func TestUpstreamPath(t *testing.T) {
	adapter := NewAdapter("/maven/")
	req := core.PackageRequest{
		Path: "/maven/com/example/foo/1.2.3/foo-1.2.3.jar",
		Kind: core.RequestKindBlob,
	}
	upstream, err := adapter.UpstreamPath(req)
	if err != nil {
		t.Fatal(err)
	}
	want := "com/example/foo/1.2.3/foo-1.2.3.jar"
	if upstream != want {
		t.Fatalf("upstream path = %q, want %q", upstream, want)
	}
}

func TestMetadataRequest(t *testing.T) {
	adapter := NewAdapter("/maven/")

	tests := []struct {
		name    string
		req     core.PackageRequest
		wantNil bool
		want    string
	}{
		{
			name: "blob gets sha1 sidecar",
			req: core.PackageRequest{
				Kind: core.RequestKindBlob,
				Path: "/maven/com/example/foo/1.2.3/foo-1.2.3.jar",
				Name: "com.example:foo", Version: "1.2.3",
			},
			want: "/maven/com/example/foo/1.2.3/foo-1.2.3.jar.sha1",
		},
		{
			name: "checksum sidecar request returns nil (now classified as metadata)",
			req: core.PackageRequest{
				Kind: core.RequestKindMetadata,
				Path: "/maven/com/example/foo/1.2.3/foo-1.2.3.jar.sha256",
			},
			wantNil: true,
		},
		{
			name: "signature request returns nil (now classified as metadata)",
			req: core.PackageRequest{
				Kind: core.RequestKindMetadata,
				Path: "/maven/com/example/foo/1.2.3/foo-1.2.3.jar.asc",
			},
			wantNil: true,
		},
		{
			name: "metadata request returns nil",
			req: core.PackageRequest{
				Kind: core.RequestKindMetadata,
				Path: "/maven/com/example/foo/1.2.3/foo-1.2.3.pom",
			},
			wantNil: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := adapter.MetadataRequest(tc.req)
			if err != nil {
				t.Fatal(err)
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
			if got.Path != tc.want {
				t.Fatalf("path = %q, want %q", got.Path, tc.want)
			}
			if got.Kind != core.RequestKindMetadata {
				t.Fatalf("kind = %q, want metadata", got.Kind)
			}
		})
	}
}

func TestDistributionMetadata(t *testing.T) {
	adapter := NewAdapter("/maven/")
	blobReq := core.PackageRequest{
		Kind:    core.RequestKindBlob,
		Path:    "/maven/com/example/foo/1.2.3/foo-1.2.3.jar",
		Name:    "com.example:foo",
		Version: "1.2.3",
	}

	t.Run("sha256 sidecar", func(t *testing.T) {
		sum := sha256.Sum256([]byte("hello"))
		hexSum := hex.EncodeToString(sum[:])
		dist, err := adapter.DistributionMetadata([]byte(hexSum+"\n"), blobReq)
		if err != nil {
			t.Fatal(err)
		}
		if dist.Hash.SHA256 != hexSum {
			t.Fatalf("SHA256 = %q, want %q", dist.Hash.SHA256, hexSum)
		}
		if dist.NativeDigest != "sha256:"+hexSum {
			t.Fatalf("NativeDigest = %q, want sha256:%s", dist.NativeDigest, hexSum)
		}
		if dist.PublishedAt != nil {
			t.Fatalf("PublishedAt = %v, want nil", dist.PublishedAt)
		}
	})

	t.Run("sha1 sidecar with filename suffix", func(t *testing.T) {
		sum := sha1.Sum([]byte("hello"))
		hexSum := hex.EncodeToString(sum[:])
		body := []byte(hexSum + "  foo-1.2.3.jar\n")
		dist, err := adapter.DistributionMetadata(body, blobReq)
		if err != nil {
			t.Fatal(err)
		}
		if dist.Hash.Shasum != hexSum {
			t.Fatalf("Shasum = %q, want %q", dist.Hash.Shasum, hexSum)
		}
		if dist.NativeDigest != "sha1:"+hexSum {
			t.Fatalf("NativeDigest = %q, want sha1:%s", dist.NativeDigest, hexSum)
		}
	})

	t.Run("empty body is malformed", func(t *testing.T) {
		_, err := adapter.DistributionMetadata([]byte(""), blobReq)
		if !errors.Is(err, ErrMalformedMetadata) {
			t.Fatalf("err = %v, want ErrMalformedMetadata", err)
		}
	})

	t.Run("non-hex body is malformed", func(t *testing.T) {
		_, err := adapter.DistributionMetadata([]byte("not-a-checksum-zzzz"), blobReq)
		if !errors.Is(err, ErrMalformedMetadata) {
			t.Fatalf("err = %v, want ErrMalformedMetadata", err)
		}
	})

	t.Run("binary garbage is malformed", func(t *testing.T) {
		_, err := adapter.DistributionMetadata([]byte{0x00, 0x01, 0x02, 0x03}, blobReq)
		if !errors.Is(err, ErrMalformedMetadata) {
			t.Fatalf("err = %v, want ErrMalformedMetadata", err)
		}
	})

	t.Run("non-blob request returns empty", func(t *testing.T) {
		metaReq := core.PackageRequest{Kind: core.RequestKindMetadata}
		dist, err := adapter.DistributionMetadata([]byte("00"), metaReq)
		if err != nil {
			t.Fatal(err)
		}
		if dist.NativeDigest != "" || dist.Hash.SHA256 != "" || dist.Hash.Shasum != "" {
			t.Fatalf("expected empty dist, got %+v", dist)
		}
	})
}

func TestRewriteMetadata(t *testing.T) {
	adapter := NewAdapter("/maven/")
	pomBody := []byte(`<?xml version="1.0"?><project><groupId>com.example</groupId><artifactId>foo</artifactId><version>1.2.3</version></project>`)

	artifact := &core.Artifact{
		Request: core.PackageRequest{
			Kind: core.RequestKindMetadata,
			Path: "/maven/com/example/foo/1.2.3/foo-1.2.3.pom",
		},
		Body: append([]byte(nil), pomBody...),
		Headers: http.Header{
			"Content-Length":   []string{"123"},
			"Etag":             []string{"\"abc\""},
			"Content-Encoding": []string{"gzip"},
			"X-Custom":         []string{"keep-me"},
		},
	}

	if err := adapter.RewriteMetadata(artifact, "http://proxy.test"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(artifact.Body), "<artifactId>foo</artifactId>") {
		t.Fatalf("body should be unmodified, got: %s", artifact.Body)
	}
	if artifact.Headers.Get("Content-Length") != "" {
		t.Fatalf("Content-Length should be cleared, got %q", artifact.Headers.Get("Content-Length"))
	}
	if artifact.Headers.Get("Etag") != "" {
		t.Fatalf("Etag should be cleared, got %q", artifact.Headers.Get("Etag"))
	}
	if artifact.Headers.Get("Content-Encoding") != "" {
		t.Fatalf("Content-Encoding should be cleared, got %q", artifact.Headers.Get("Content-Encoding"))
	}
	if artifact.Headers.Get("X-Custom") != "keep-me" {
		t.Fatalf("unexpected loss of X-Custom header")
	}
	if artifact.ContentType != "application/xml" {
		t.Fatalf("ContentType = %q, want application/xml", artifact.ContentType)
	}
}

func TestRewriteMetadataMavenMetadataXML(t *testing.T) {
	adapter := NewAdapter("/maven/")
	artifact := &core.Artifact{
		Request: core.PackageRequest{
			Kind: core.RequestKindMetadata,
			Path: "/maven/com/example/foo/maven-metadata.xml",
		},
		Body:    []byte(`<metadata/>`),
		Headers: http.Header{},
	}
	if err := adapter.RewriteMetadata(artifact, ""); err != nil {
		t.Fatal(err)
	}
	if artifact.ContentType != "application/xml" {
		t.Fatalf("ContentType = %q, want application/xml", artifact.ContentType)
	}
}

func TestSerializeError(t *testing.T) {
	adapter := NewAdapter("/maven/")
	rec := httptest.NewRecorder()
	if err := adapter.SerializeError(rec, &core.PackageRequest{}, http.StatusNotFound, "not found"); err != nil {
		t.Fatal(err)
	}
	resp := rec.Result()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusNotFound)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("Content-Type = %q, want text/plain", ct)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "not found") {
		t.Fatalf("body = %q, want it to contain 'not found'", body)
	}
}

func TestSerializeResponse(t *testing.T) {
	adapter := NewAdapter("/maven/")
	body := []byte("payload")
	artifact := &core.Artifact{
		Request: core.PackageRequest{
			Kind:   core.RequestKindBlob,
			Method: http.MethodGet,
			Path:   "/maven/com/example/foo/1.2.3/foo-1.2.3.jar",
		},
		Body:        body,
		SizeBytes:   int64(len(body)),
		StatusCode:  http.StatusOK,
		ContentType: "application/java-archive",
		Headers:     http.Header{"X-Custom": []string{"yes"}},
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/maven/com/example/foo/1.2.3/foo-1.2.3.jar", nil)
	if err := adapter.SerializeResponse(rec, req, artifact); err != nil {
		t.Fatal(err)
	}
	resp := rec.Result()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if resp.Header.Get("Content-Type") != "application/java-archive" {
		t.Fatalf("Content-Type = %q", resp.Header.Get("Content-Type"))
	}
	if resp.Header.Get("X-Custom") != "yes" {
		t.Fatalf("X-Custom header was dropped")
	}
	got, _ := io.ReadAll(resp.Body)
	if string(got) != "payload" {
		t.Fatalf("body = %q, want payload", got)
	}
}

// TestSerializeResponse_HonoursConditional exercises the new conditional-request
// path end-to-end: a second request carrying an If-None-Match that matches the
// first response's ETag must return 304 with no body.
func TestSerializeResponse_HonoursConditional(t *testing.T) {
	adapter := NewAdapter("/maven/")
	body := []byte("jar-bytes")
	artifact := &core.Artifact{
		Request: core.PackageRequest{
			Kind:   core.RequestKindBlob,
			Method: http.MethodGet,
			Path:   "/maven/com/example/foo/1.2.3/foo-1.2.3.jar",
		},
		Body:        body,
		SizeBytes:   int64(len(body)),
		StatusCode:  http.StatusOK,
		ContentType: "application/java-archive",
		SHA256:      hexSHA256(body),
		Headers:     http.Header{},
	}

	rec1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodGet, "/maven/com/example/foo/1.2.3/foo-1.2.3.jar", nil)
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
	req2 := httptest.NewRequest(http.MethodGet, "/maven/com/example/foo/1.2.3/foo-1.2.3.jar", nil)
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

func TestAdapterAgainstUpstreamServer(t *testing.T) {
	const (
		blobPath  = "com/example/foo/1.2.3/foo-1.2.3.jar"
		pomPath   = "com/example/foo/1.2.3/foo-1.2.3.pom"
		jarBody   = "fake-jar-body"
		pomBody   = `<?xml version="1.0"?><project><groupId>com.example</groupId><artifactId>foo</artifactId><version>1.2.3</version></project>`
	)
	sum := sha1.Sum([]byte(jarBody))
	hexSum := hex.EncodeToString(sum[:])

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch strings.TrimPrefix(r.URL.Path, "/maven2/") {
		case blobPath:
			_, _ = w.Write([]byte(jarBody))
		case blobPath + ".sha1":
			_, _ = w.Write([]byte(hexSum + "\n"))
		case pomPath:
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(pomBody))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(upstream.Close)

	adapter := NewAdapter("/maven/")

	jarReq := httptest.NewRequest(http.MethodGet, "/maven/"+blobPath, nil)
	parsed, err := adapter.ParseRequest(jarReq)
	if err != nil || parsed == nil {
		t.Fatalf("ParseRequest: %v %+v", err, parsed)
	}
	sidecarReq, err := adapter.MetadataRequest(*parsed)
	if err != nil || sidecarReq == nil {
		t.Fatalf("MetadataRequest: %v %+v", err, sidecarReq)
	}
	sidecarUpstream, err := adapter.UpstreamPath(*sidecarReq)
	if err != nil {
		t.Fatal(err)
	}
	if sidecarUpstream != blobPath+".sha1" {
		t.Fatalf("sidecar upstream = %q, want %q", sidecarUpstream, blobPath+".sha1")
	}

	sidecarURL := upstream.URL + "/maven2/" + sidecarUpstream
	resp, err := http.Get(sidecarURL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sidecar status = %d, want 200", resp.StatusCode)
	}
	sidecarBody, _ := io.ReadAll(resp.Body)
	dist, err := adapter.DistributionMetadata(sidecarBody, *parsed)
	if err != nil {
		t.Fatalf("DistributionMetadata: %v", err)
	}
	if dist.Hash.Shasum != hexSum {
		t.Fatalf("Shasum = %q, want %q", dist.Hash.Shasum, hexSum)
	}

	missingSidecar := upstream.URL + "/maven2/com/example/foo/1.2.3/missing.jar.sha1"
	resp404, err := http.Get(missingSidecar)
	if err != nil {
		t.Fatal(err)
	}
	resp404.Body.Close()
	if resp404.StatusCode != http.StatusNotFound {
		t.Fatalf("missing sidecar status = %d, want 404", resp404.StatusCode)
	}

	pomReq := httptest.NewRequest(http.MethodGet, "/maven/"+pomPath, nil)
	pomParsed, err := adapter.ParseRequest(pomReq)
	if err != nil || pomParsed == nil {
		t.Fatal(err)
	}
	pomUpstream, err := adapter.UpstreamPath(*pomParsed)
	if err != nil {
		t.Fatal(err)
	}
	pomResp, err := http.Get(upstream.URL + "/maven2/" + pomUpstream)
	if err != nil {
		t.Fatal(err)
	}
	defer pomResp.Body.Close()
	pomBytes, _ := io.ReadAll(pomResp.Body)
	pomArtifact := &core.Artifact{
		Request: *pomParsed,
		Body:    pomBytes,
		Headers: http.Header{"Content-Length": []string{"999"}, "Etag": []string{"x"}},
	}
	if err := adapter.RewriteMetadata(pomArtifact, "http://proxy.test"); err != nil {
		t.Fatal(err)
	}
	if string(pomArtifact.Body) != pomBody {
		t.Fatalf("POM body changed: got %q", pomArtifact.Body)
	}
	if pomArtifact.ContentType != "application/xml" {
		t.Fatalf("POM ContentType = %q", pomArtifact.ContentType)
	}
	if pomArtifact.Headers.Get("Content-Length") != "" {
		t.Fatalf("Content-Length should be cleared")
	}

	if _, err := url.Parse(upstream.URL + "/maven2/" + pomUpstream); err != nil {
		t.Fatalf("url parse: %v", err)
	}
}
