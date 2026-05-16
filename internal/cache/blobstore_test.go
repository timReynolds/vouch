package cache

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/timreynolds/vouch/internal/core"
)

func TestBlobStoreMemBucketRoundTripsMetadata(t *testing.T) {
	store, err := OpenBlobStore(context.Background(), "mem://")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	req := core.PackageRequest{
		Ecosystem: "npm",
		Name:      "left-pad",
		Kind:      core.RequestKindMetadata,
		Method:    http.MethodGet,
		Path:      "/npm/left-pad",
	}
	artifact := &core.Artifact{
		Request:     req,
		StatusCode:  200,
		ContentType: "application/json",
		Body:        []byte(`{"name":"left-pad"}`),
		FetchedAt:   time.Unix(0, 0).UTC(),
	}
	now := time.Unix(1000, 0)
	if err := store.PutMetadata(context.Background(), artifact, time.Minute, now); err != nil {
		t.Fatal(err)
	}
	got, ok, err := store.GetMetadata(context.Background(), req, now.Add(30*time.Second))
	if err != nil || !ok {
		t.Fatalf("GetMetadata = (%v, %v, %v)", got, ok, err)
	}
	if string(got.Body) != string(artifact.Body) {
		t.Fatalf("metadata body = %q, want %q", got.Body, artifact.Body)
	}

	expired, ok, err := store.GetMetadata(context.Background(), req, now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatalf("expected expired metadata, got %v", expired)
	}
}

func TestBlobStoreMemBucketRoundTripsBlob(t *testing.T) {
	store, err := OpenBlobStore(context.Background(), "mem://")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	body := []byte("the artifact bytes")
	digest := sha512Integrity(body)
	req := core.PackageRequest{
		Ecosystem: "npm",
		Name:      "left-pad",
		Version:   "1.0.0",
		Kind:      core.RequestKindBlob,
		Method:    http.MethodGet,
		Path:      "/npm/left-pad/-/left-pad-1.0.0.tgz",
	}
	artifact := &core.Artifact{
		Request:      req,
		StatusCode:   200,
		Body:         body,
		SizeBytes:    int64(len(body)),
		SHA256:       sha256Hex(body),
		NativeDigest: digest,
	}
	if err := store.PutBlob(context.Background(), artifact); err != nil {
		t.Fatal(err)
	}
	got, ok, err := store.GetBlob(context.Background(), req, digest)
	if err != nil || !ok {
		t.Fatalf("GetBlob = (%v, %v, %v)", got, ok, err)
	}
	defer got.Close()
	if got.BodyFile == nil {
		t.Fatal("blob body should be file-backed")
	}
	gotBody, err := got.BodyBytes()
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBody) != string(body) {
		t.Fatalf("blob body = %q, want %q", gotBody, body)
	}

	miss, ok, err := store.GetBlob(context.Background(), req, "sha512-totally-different")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatalf("expected miss on digest mismatch, got %v", miss)
	}
}

func sha512Integrity(body []byte) string {
	sum := sha512.Sum512(body)
	return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
}

func TestBlobStore_MetadataRoundTrip(t *testing.T) {
	store, err := OpenBlobStore(context.Background(), "mem://")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	body := make([]byte, 1<<20) // 1 MiB
	if _, err := rand.Read(body); err != nil {
		t.Fatal(err)
	}
	req := core.PackageRequest{
		Ecosystem: "npm",
		Name:      "typescript",
		Kind:      core.RequestKindMetadata,
		Method:    http.MethodGet,
		Path:      "/npm/typescript",
	}
	artifact := &core.Artifact{
		Request:     req,
		StatusCode:  200,
		ContentType: "application/json",
		Body:        body,
		FetchedAt:   time.Unix(0, 0).UTC(),
	}
	now := time.Unix(1000, 0)
	if err := store.PutMetadata(context.Background(), artifact, time.Hour, now); err != nil {
		t.Fatal(err)
	}
	got, ok, err := store.GetMetadata(context.Background(), req, now.Add(time.Minute))
	if err != nil || !ok {
		t.Fatalf("GetMetadata = (%v, %v, %v)", got, ok, err)
	}
	if !bytes.Equal(got.Body, body) {
		t.Fatalf("metadata body bytes do not match (len got=%d want=%d)", len(got.Body), len(body))
	}
}

// TestBlobStore_MetadataKeyVariesByAccept guards against a regression
// where pypi PEP 691 content-negotiated responses (JSON vs HTML at the
// same URL) could share a cache entry and poison each other.
func TestBlobStore_MetadataKeyVariesByAccept(t *testing.T) {
	htmlReq := core.PackageRequest{
		Ecosystem: "pypi",
		Name:      "requests",
		Kind:      core.RequestKindMetadata,
		Path:      "/pypi/simple/requests/",
	}
	jsonReq := htmlReq
	jsonReq.Accept = "application/vnd.pypi.simple.v1+json"
	if metadataKey(htmlReq) == metadataKey(jsonReq) {
		t.Fatalf("metadataKey collapsed HTML/JSON Simple variants to same key: %q", metadataKey(htmlReq))
	}
}

func TestBlobStore_MetadataExpiry(t *testing.T) {
	store, err := OpenBlobStore(context.Background(), "mem://")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	req := core.PackageRequest{
		Ecosystem: "npm",
		Name:      "left-pad",
		Kind:      core.RequestKindMetadata,
		Method:    http.MethodGet,
		Path:      "/npm/left-pad",
	}
	artifact := &core.Artifact{
		Request:    req,
		StatusCode: 200,
		Body:       []byte(`{"name":"left-pad"}`),
		FetchedAt:  time.Unix(0, 0).UTC(),
	}
	now := time.Unix(1000, 0)
	if err := store.PutMetadata(context.Background(), artifact, time.Second, now); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := store.GetMetadata(context.Background(), req, now); err != nil || !ok {
		t.Fatalf("expected fresh hit, got ok=%v err=%v", ok, err)
	}
	got, ok, err := store.GetMetadata(context.Background(), req, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatalf("expected expired miss, got %v", got)
	}
}

func TestBlobStore_MetadataConcurrentReads(t *testing.T) {
	store, err := OpenBlobStore(context.Background(), "mem://")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	body := make([]byte, 256<<10) // 256 KiB
	if _, err := rand.Read(body); err != nil {
		t.Fatal(err)
	}
	req := core.PackageRequest{
		Ecosystem: "npm",
		Name:      "typescript",
		Kind:      core.RequestKindMetadata,
		Method:    http.MethodGet,
		Path:      "/npm/typescript",
	}
	artifact := &core.Artifact{
		Request:    req,
		StatusCode: 200,
		Body:       body,
		FetchedAt:  time.Unix(0, 0).UTC(),
	}
	now := time.Unix(1000, 0)
	if err := store.PutMetadata(context.Background(), artifact, time.Hour, now); err != nil {
		t.Fatal(err)
	}

	const readers = 20
	var wg sync.WaitGroup
	errs := make(chan error, readers)
	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, ok, err := store.GetMetadata(context.Background(), req, now.Add(time.Minute))
			if err != nil {
				errs <- err
				return
			}
			if !ok {
				errs <- errMetadataMiss
				return
			}
			if !bytes.Equal(got.Body, body) {
				errs <- errMetadataBodyMismatch
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent GetMetadata: %v", err)
	}
}

func TestBlobStore_MetadataLegacyMiss(t *testing.T) {
	store, err := OpenBlobStore(context.Background(), "mem://")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	req := core.PackageRequest{
		Ecosystem: "npm",
		Name:      "left-pad",
		Kind:      core.RequestKindMetadata,
		Method:    http.MethodGet,
		Path:      "/npm/left-pad",
	}
	// Write an entry that does not match the new sidecar format: either
	// garbage bytes that fail JSON decode, or a sidecar-shaped record
	// missing the BodySHA256 pointer.
	if err := store.bucket.WriteAll(context.Background(), metadataKey(req), []byte("not valid json"), nil); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := store.GetMetadata(context.Background(), req, time.Unix(2000, 0)); err != nil || ok {
		t.Fatalf("expected legacy miss, got ok=%v err=%v", ok, err)
	}
	// Also test the "valid JSON without body pointer" path.
	if err := store.bucket.WriteAll(context.Background(), metadataKey(req), []byte(`{"artifact":{},"expires_at":"2099-01-01T00:00:00Z"}`), nil); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := store.GetMetadata(context.Background(), req, time.Unix(2000, 0)); err != nil || ok {
		t.Fatalf("expected miss on missing body pointer, got ok=%v err=%v", ok, err)
	}
}

var (
	errMetadataMiss         = sentinel("GetMetadata returned ok=false")
	errMetadataBodyMismatch = sentinel("GetMetadata body bytes do not match")
)

type sentinel string

func (s sentinel) Error() string { return string(s) }
