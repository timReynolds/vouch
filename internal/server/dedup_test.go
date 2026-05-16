package server

import (
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/timreynolds/vouch/internal/core"
)

func TestBlobKeyIncludesPath(t *testing.T) {
	base := core.PackageRequest{
		Ecosystem: "pypi",
		Name:      "sample-project",
		Version:   "1.0.0",
		Kind:      core.RequestKindBlob,
	}
	wheel := base
	wheel.Path = "/pypi/sample-project/1.0.0/files/packages/sample.whl"
	sdist := base
	sdist.Path = "/pypi/sample-project/1.0.0/files/packages/sample.tar.gz"

	if blobKey(wheel) == blobKey(sdist) {
		t.Fatalf("blob key should distinguish different artifacts for the same version")
	}
}

// TestDedup_WaitersShareBody verifies that N concurrent dedup waiters
// for the same metadata key receive results whose Body field shares
// the same underlying byte slice. This is the memory-amplification
// fix: deep-copying the body to each waiter previously caused OOMs
// when many concurrent requests fanned out behind a large packument.
func TestDedup_WaitersShareBody(t *testing.T) {
	const waiters = 5

	req := core.PackageRequest{
		Ecosystem: "npm",
		Name:      "@example/pkg",
		Path:      "/npm/@example/pkg",
		Kind:      core.RequestKindMetadata,
	}

	body := make([]byte, 1<<16) // 64 KiB, large enough to make sharing obvious
	for i := range body {
		body[i] = byte(i)
	}

	var dedup upstreamDedup
	var fetchCount atomic.Int32
	release := make(chan struct{})
	queued := make(chan struct{}, waiters)

	fetch := func() (*core.UpstreamResult, error) {
		fetchCount.Add(1)
		// Wait until all waiters have queued behind us so we exercise
		// the waiter path rather than a serial run.
		<-release
		return &core.UpstreamResult{
			Artifact: &core.Artifact{
				Request:    req,
				StatusCode: http.StatusOK,
				Body:       body,
				Headers:    http.Header{"Content-Type": []string{"application/json"}},
				SizeBytes:  int64(len(body)),
			},
		}, nil
	}

	results := make([]*core.UpstreamResult, waiters)
	errs := make([]error, waiters)
	var wg sync.WaitGroup
	wg.Add(waiters)

	for i := 0; i < waiters; i++ {
		go func(idx int) {
			defer wg.Done()
			res, _, err := dedup.doMetadata(req, func() (*core.UpstreamResult, error) {
				queued <- struct{}{}
				return fetch()
			})
			results[idx] = res
			errs[idx] = err
		}(i)
	}

	// Wait for the leader to enter fetch and signal queued. The other
	// waiters will pile up behind the in-flight call; we give them a
	// tick to land in the waiters path before releasing.
	<-queued
	time.Sleep(50 * time.Millisecond)
	close(release)

	wg.Wait()

	if got := fetchCount.Load(); got != 1 {
		t.Fatalf("expected exactly one upstream fetch, got %d", got)
	}

	want := unsafe.SliceData(body)
	for i, res := range results {
		if errs[i] != nil {
			t.Fatalf("waiter %d returned error: %v", i, errs[i])
		}
		if res == nil || res.Artifact == nil {
			t.Fatalf("waiter %d got nil result", i)
		}
		got := unsafe.SliceData(res.Artifact.Body)
		if got != want {
			t.Fatalf("waiter %d Body backing array differs from leader: got %p want %p", i, got, want)
		}
	}
}
