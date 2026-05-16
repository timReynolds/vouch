package core

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func hexSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// quotedETag returns the wire-format ETag value (quoted SHA256) for the given
// payload, matching what ServeArtifactBody writes.
func quotedETag(data []byte) string {
	return `"` + hexSHA256(data) + `"`
}

func newBlobArtifact(body []byte) *Artifact {
	return &Artifact{
		Request: PackageRequest{
			Kind:   RequestKindBlob,
			Method: http.MethodGet,
			Path:   "/blob",
		},
		Body:      body,
		SizeBytes: int64(len(body)),
		SHA256:    hexSHA256(body),
		FetchedAt: time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
	}
}

func TestServeArtifactBody_BasicBody(t *testing.T) {
	body := []byte("hello world payload")
	artifact := newBlobArtifact(body)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/blob", nil)

	if err := ServeArtifactBody(rec, req, artifact); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	got, _ := io.ReadAll(rec.Result().Body)
	if string(got) != string(body) {
		t.Fatalf("body = %q, want %q", got, body)
	}
	if etag := rec.Header().Get("ETag"); etag != quotedETag(body) {
		t.Fatalf("ETag = %q, want %q", etag, quotedETag(body))
	}
}

func TestServeArtifactBody_IfNoneMatch_Matches_Returns304(t *testing.T) {
	body := []byte("conditional-payload")
	artifact := newBlobArtifact(body)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/blob", nil)
	req.Header.Set("If-None-Match", quotedETag(body))

	if err := ServeArtifactBody(rec, req, artifact); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusNotModified {
		t.Fatalf("status = %d, want 304", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("body = %q, want empty", rec.Body.String())
	}
}

func TestServeArtifactBody_IfNoneMatch_Mismatch_Returns200(t *testing.T) {
	body := []byte("conditional-payload-mismatch")
	artifact := newBlobArtifact(body)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/blob", nil)
	req.Header.Set("If-None-Match", `"deadbeef"`)

	if err := ServeArtifactBody(rec, req, artifact); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	got, _ := io.ReadAll(rec.Result().Body)
	if string(got) != string(body) {
		t.Fatalf("body = %q, want %q", got, body)
	}
}

func TestServeArtifactBody_IfModifiedSince_Future_Returns304(t *testing.T) {
	body := []byte("modtime-payload-future")
	artifact := newBlobArtifact(body)
	// Request asks "if modified since one hour after FetchedAt"; the body
	// is older than that, so the server must reply 304.
	future := artifact.FetchedAt.Add(time.Hour)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/blob", nil)
	req.Header.Set("If-Modified-Since", future.UTC().Format(http.TimeFormat))

	if err := ServeArtifactBody(rec, req, artifact); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusNotModified {
		t.Fatalf("status = %d, want 304", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("body = %q, want empty", rec.Body.String())
	}
}

func TestServeArtifactBody_IfModifiedSince_Past_Returns200(t *testing.T) {
	body := []byte("modtime-payload-past")
	artifact := newBlobArtifact(body)
	past := artifact.FetchedAt.Add(-time.Hour)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/blob", nil)
	req.Header.Set("If-Modified-Since", past.UTC().Format(http.TimeFormat))

	if err := ServeArtifactBody(rec, req, artifact); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	got, _ := io.ReadAll(rec.Result().Body)
	if string(got) != string(body) {
		t.Fatalf("body = %q, want %q", got, body)
	}
}

// TestServeArtifactBody_PrefersUpstreamLastModified pins the contract
// that the Last-Modified header in the response reflects the upstream
// artifact's true modification time, not the time vouch happened to
// fetch the bytes. Without this, clients that key their cache on
// Last-Modified see a fresh-looking timestamp every revalidation and
// `If-Modified-Since: <upstream true mtime>` can never match.
func TestServeArtifactBody_PrefersUpstreamLastModified(t *testing.T) {
	body := []byte("payload")
	artifact := newBlobArtifact(body)
	upstreamMtime := time.Date(2022, 2, 8, 13, 33, 51, 0, time.UTC)
	artifact.Headers = http.Header{}
	artifact.Headers.Set("Last-Modified", upstreamMtime.Format(http.TimeFormat))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/blob", nil)
	if err := ServeArtifactBody(rec, req, artifact); err != nil {
		t.Fatal(err)
	}
	got := rec.Result().Header.Get("Last-Modified")
	parsed, err := http.ParseTime(got)
	if err != nil {
		t.Fatalf("Last-Modified = %q is not a valid HTTP date: %v", got, err)
	}
	if !parsed.Equal(upstreamMtime) {
		t.Fatalf("Last-Modified = %v, want upstream value %v (FetchedAt = %v)", parsed, upstreamMtime, artifact.FetchedAt)
	}

	// And the corresponding If-Modified-Since must trigger a 304 — that's
	// the round-trip clients depend on.
	rec304 := httptest.NewRecorder()
	req304 := httptest.NewRequest(http.MethodGet, "/blob", nil)
	req304.Header.Set("If-Modified-Since", upstreamMtime.Format(http.TimeFormat))
	if err := ServeArtifactBody(rec304, req304, artifact); err != nil {
		t.Fatal(err)
	}
	if rec304.Code != http.StatusNotModified {
		t.Fatalf("If-Modified-Since against upstream mtime: status = %d, want 304", rec304.Code)
	}
}

// TestServeArtifactBody_FallsBackToFetchedAtWhenNoUpstreamMtime covers
// the case where upstream returned no Last-Modified — we still need a
// usable modtime for ServeContent so conditional caching works for
// clients that pin to whatever timestamp we emitted last time.
func TestServeArtifactBody_FallsBackToFetchedAtWhenNoUpstreamMtime(t *testing.T) {
	body := []byte("payload-no-mtime")
	artifact := newBlobArtifact(body) // Headers nil; FetchedAt set
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/blob", nil)
	if err := ServeArtifactBody(rec, req, artifact); err != nil {
		t.Fatal(err)
	}
	got, err := http.ParseTime(rec.Result().Header.Get("Last-Modified"))
	if err != nil {
		t.Fatalf("Last-Modified parse: %v", err)
	}
	if !got.Equal(artifact.FetchedAt) {
		t.Fatalf("Last-Modified = %v, want FetchedAt fallback %v", got, artifact.FetchedAt)
	}
}

func TestServeArtifactBody_RangeRequest_Returns206(t *testing.T) {
	// Use a long enough payload that bytes=0-99 is a strict subrange.
	body := []byte(strings.Repeat("X", 1024))
	artifact := newBlobArtifact(body)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/blob", nil)
	req.Header.Set("Range", "bytes=0-99")

	if err := ServeArtifactBody(rec, req, artifact); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusPartialContent {
		t.Fatalf("status = %d, want 206", rec.Code)
	}
	if cr := rec.Header().Get("Content-Range"); cr != "bytes 0-99/1024" {
		t.Fatalf("Content-Range = %q, want %q", cr, "bytes 0-99/1024")
	}
	got, _ := io.ReadAll(rec.Result().Body)
	if len(got) != 100 {
		t.Fatalf("body length = %d, want 100", len(got))
	}
}

func TestServeArtifactBody_HEAD_NoBody(t *testing.T) {
	body := []byte("head-method-payload")
	artifact := newBlobArtifact(body)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodHead, "/blob", nil)

	if err := ServeArtifactBody(rec, req, artifact); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("HEAD body = %q, want empty", rec.Body.String())
	}
	if etag := rec.Header().Get("ETag"); etag != quotedETag(body) {
		t.Fatalf("ETag = %q, want %q", etag, quotedETag(body))
	}
}

func TestServeArtifactBody_BodyFile(t *testing.T) {
	body := []byte("on-disk-payload")
	dir := t.TempDir()
	path := filepath.Join(dir, "blob.bin")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	artifact := &Artifact{
		Request: PackageRequest{
			Kind:   RequestKindBlob,
			Method: http.MethodGet,
			Path:   "/blob",
		},
		BodyFile:  NewBodyFile(path, false),
		SizeBytes: int64(len(body)),
		SHA256:    hexSHA256(body),
		FetchedAt: time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
	}

	t.Run("normal GET", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/blob", nil)
		if err := ServeArtifactBody(rec, req, artifact); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		got, _ := io.ReadAll(rec.Result().Body)
		if string(got) != string(body) {
			t.Fatalf("body = %q, want %q", got, body)
		}
	})

	t.Run("conditional 304", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/blob", nil)
		req.Header.Set("If-None-Match", quotedETag(body))
		if err := ServeArtifactBody(rec, req, artifact); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusNotModified {
			t.Fatalf("status = %d, want 304", rec.Code)
		}
	})
}

func TestServeArtifactBody_PreservesExistingETag(t *testing.T) {
	body := []byte("preserve-etag-payload")
	artifact := newBlobArtifact(body)
	rec := httptest.NewRecorder()
	const customETag = `"upstream-etag-value"`
	rec.Header().Set("ETag", customETag)
	req := httptest.NewRequest(http.MethodGet, "/blob", nil)

	if err := ServeArtifactBody(rec, req, artifact); err != nil {
		t.Fatal(err)
	}
	if etag := rec.Header().Get("ETag"); etag != customETag {
		t.Fatalf("ETag = %q, want %q (caller value preserved)", etag, customETag)
	}
}

// TestServeArtifactBody_NoSHA256_ComputesFromBody verifies that
// when an artifact lacks a precomputed SHA256 hash (typical for
// rewritten metadata responses), ServeArtifactBody derives one from
// the body so conditional GETs via If-None-Match keep working.
func TestServeArtifactBody_NoSHA256_ComputesFromBody(t *testing.T) {
	body := []byte("derived-etag-payload")
	sum := sha256.Sum256(body)
	wantETag := `"` + hex.EncodeToString(sum[:]) + `"`

	artifact := &Artifact{
		Request: PackageRequest{
			Kind:   RequestKindMetadata,
			Method: http.MethodGet,
			Path:   "/metadata",
		},
		Body:      body,
		SizeBytes: int64(len(body)),
		FetchedAt: time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metadata", nil)

	if err := ServeArtifactBody(rec, req, artifact); err != nil {
		t.Fatal(err)
	}
	if etag := rec.Header().Get("ETag"); etag != wantETag {
		t.Fatalf("ETag = %q, want %q (derived from body)", etag, wantETag)
	}
}

// TestServeArtifactBody_NoSHA256_NoBody_NoETag covers an edge case:
// when there's neither a precomputed SHA256, a body, nor a BodyFile
// to derive one from, no ETag is set. (HEAD or 0-byte responses.)
func TestServeArtifactBody_NoSHA256_NoBody_NoETag(t *testing.T) {
	artifact := &Artifact{
		Request: PackageRequest{
			Kind:   RequestKindBlob,
			Method: http.MethodGet,
			Path:   "/blob",
		},
		FetchedAt: time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/blob", nil)

	if err := ServeArtifactBody(rec, req, artifact); err != nil {
		t.Fatal(err)
	}
	if etag := rec.Header().Get("ETag"); etag != "" {
		t.Fatalf("ETag = %q, want empty when artifact has neither SHA256 nor body", etag)
	}
}
