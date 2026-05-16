package server

import (
	"sync"

	"github.com/timreynolds/vouch/internal/core"
)

// upstreamDedup deduplicates concurrent upstream fetches for the same
// (ecosystem, package, version, kind) key. The first caller does the work;
// later callers wait on the same in-flight call and receive the same
// result. Cache hits should not pass through this — only the cache-miss
// path benefits.
type upstreamDedup struct {
	mu       sync.Mutex
	metadata map[string]*upstreamCall
	blob     map[string]*upstreamCall
}

type upstreamCall struct {
	done    chan struct{}
	result  *core.UpstreamResult
	err     error
	waiters int
}

func metadataKey(req core.PackageRequest) string {
	return req.Ecosystem + "|" + req.Name + "|" + req.Path
}

func blobKey(req core.PackageRequest) string {
	return req.Ecosystem + "|" + req.Name + "|" + req.Version + "|" + req.Path
}

// doMetadata runs fn deduplicated by the metadata key. Returns the
// result of the first caller, the shared flag (true when waiting on a
// peer), and the error.
func (d *upstreamDedup) doMetadata(req core.PackageRequest, fn func() (*core.UpstreamResult, error)) (*core.UpstreamResult, bool, error) {
	return d.do(&d.metadata, metadataKey(req), fn)
}

// doBlob runs fn deduplicated by the blob key.
func (d *upstreamDedup) doBlob(req core.PackageRequest, fn func() (*core.UpstreamResult, error)) (*core.UpstreamResult, bool, error) {
	return d.do(&d.blob, blobKey(req), fn)
}

func (d *upstreamDedup) do(calls *map[string]*upstreamCall, key string, fn func() (*core.UpstreamResult, error)) (*core.UpstreamResult, bool, error) {
	d.mu.Lock()
	if *calls == nil {
		*calls = make(map[string]*upstreamCall)
	}
	if call, ok := (*calls)[key]; ok {
		call.waiters++
		d.mu.Unlock()
		<-call.done
		// CloneShareBody (not Clone): N concurrent waiters share the
		// upstream body slice. The body is read-only after fetch — all
		// downstream consumers either read it or replace the field
		// outright. Deep-copying here is what OOM'd the proxy when a
		// large packument fanned out across ~20 concurrent waiters.
		result := call.result.CloneShareBody()
		err := call.err
		d.release(calls, key, call)
		return result, true, err
	}

	call := &upstreamCall{done: make(chan struct{}), waiters: 1}
	(*calls)[key] = call
	d.mu.Unlock()

	call.result, call.err = fn()
	close(call.done)
	// Leader uses CloneShareBody too: the body slice is identical to the
	// one held by call.result and released when the last waiter closes
	// its artifact. Sharing is safe under the same read-only contract.
	result := call.result.CloneShareBody()
	err := call.err
	d.release(calls, key, call)
	return result, false, err
}

func (d *upstreamDedup) release(calls *map[string]*upstreamCall, key string, call *upstreamCall) {
	d.mu.Lock()
	defer d.mu.Unlock()
	call.waiters--
	if call.waiters > 0 {
		return
	}
	delete(*calls, key)
	if call.result != nil {
		if err := call.result.Close(); err != nil {
			// Temporary body cleanup is best-effort here; the request paths
			// still own cloned artifacts and will close them independently.
			_ = err
		}
	}
}
