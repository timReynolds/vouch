package server

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/timreynolds/vouch/internal/core"
	"github.com/timreynolds/vouch/internal/ecosystem/npm"
	"github.com/timreynolds/vouch/internal/policy"
	celpkg "github.com/timreynolds/vouch/internal/policy/cel"
)

// newCacheTestEngine returns an Engine wired to the default CEL bundle.
// Tests that exercise the cache supply their own filter func and never
// actually invoke the engine — this is just to satisfy the signature.
func newCacheTestEngine(t *testing.T) *policy.Engine {
	t.Helper()
	bundle, err := celpkg.DefaultBundle()
	if err != nil {
		t.Fatalf("DefaultBundle: %v", err)
	}
	evaluator, err := celpkg.New(bundle)
	if err != nil {
		t.Fatalf("celpkg.New: %v", err)
	}
	_ = slog.Default()
	return policy.NewEngine(policy.EngineConfig{}, evaluator)
}

// artifactFor returns a minimal artifact addressing the named package.
// The body bytes are arbitrary — the test supplies a fake filter that
// inspects them as opaque input.
func artifactFor(name string, body []byte) *core.Artifact {
	return &core.Artifact{
		Request: core.PackageRequest{Ecosystem: "npm", Name: name},
		Body:    body,
	}
}

// stubFilter records how often it was invoked. It returns a fresh
// rewritten slice so the test can prove all callers received the same
// underlying bytes (by pointer/identity).
type stubFilter struct {
	calls   atomic.Int32
	output  []byte
	removed []string
	delay   time.Duration
	err     error
}

func (s *stubFilter) filter(_ []byte, _ npm.VersionEvaluator) ([]byte, []string, error) {
	s.calls.Add(1)
	if s.delay > 0 {
		time.Sleep(s.delay)
	}
	if s.err != nil {
		return nil, nil, s.err
	}
	return s.output, s.removed, nil
}

func TestNPMFilterCache_Hit(t *testing.T) {
	stub := &stubFilter{output: []byte("rewritten"), removed: []string{"1.0.0"}}
	cache := newNPMFilterCache(30*time.Second, 8)
	cache.filter = stub.filter

	engine := newCacheTestEngine(t)
	art := artifactFor("typescript", []byte("upstream"))

	body1, removed1, err := cache.Filter(context.Background(), art, engine)
	if err != nil {
		t.Fatalf("first Filter: %v", err)
	}
	body2, removed2, err := cache.Filter(context.Background(), art, engine)
	if err != nil {
		t.Fatalf("second Filter: %v", err)
	}

	if got := stub.calls.Load(); got != 1 {
		t.Fatalf("inner filter calls = %d, want 1", got)
	}
	if &body1[0] != &body2[0] {
		t.Fatalf("expected shared backing array, got distinct slices")
	}
	if len(removed1) != 1 || len(removed2) != 1 || removed1[0] != removed2[0] {
		t.Fatalf("removed lists diverged: %v vs %v", removed1, removed2)
	}
}

func TestNPMFilterCache_Expiry(t *testing.T) {
	stub := &stubFilter{output: []byte("rewritten")}
	cache := newNPMFilterCache(10*time.Millisecond, 8)
	cache.filter = stub.filter

	// Override the clock so we don't have to actually sleep.
	var virtualNow atomic.Int64
	virtualNow.Store(time.Now().UnixNano())
	cache.now = func() time.Time { return time.Unix(0, virtualNow.Load()) }

	engine := newCacheTestEngine(t)
	art := artifactFor("typescript", []byte("upstream"))

	if _, _, err := cache.Filter(context.Background(), art, engine); err != nil {
		t.Fatal(err)
	}
	// Jump past the TTL.
	virtualNow.Add(int64(time.Second))
	if _, _, err := cache.Filter(context.Background(), art, engine); err != nil {
		t.Fatal(err)
	}

	if got := stub.calls.Load(); got != 2 {
		t.Fatalf("inner filter calls = %d, want 2 (cache should have expired)", got)
	}
}

func TestNPMFilterCache_ConcurrentDedup(t *testing.T) {
	stub := &stubFilter{
		output:  []byte("rewritten"),
		removed: []string{"1.0.0", "2.0.0"},
		delay:   25 * time.Millisecond,
	}
	cache := newNPMFilterCache(30*time.Second, 8)
	cache.filter = stub.filter

	engine := newCacheTestEngine(t)
	art := artifactFor("typescript", []byte("upstream"))

	const N = 10
	var wg sync.WaitGroup
	bodies := make([][]byte, N)
	errs := make([]error, N)
	wg.Add(N)
	for i := 0; i < N; i++ {
		i := i
		go func() {
			defer wg.Done()
			body, _, err := cache.Filter(context.Background(), art, engine)
			bodies[i] = body
			errs[i] = err
		}()
	}
	wg.Wait()

	if got := stub.calls.Load(); got != 1 {
		t.Fatalf("inner filter calls = %d, want 1", got)
	}
	for i, err := range errs {
		if err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	// All callers should reference the same underlying array.
	first := &bodies[0][0]
	for i := 1; i < N; i++ {
		if &bodies[i][0] != first {
			t.Fatalf("call %d returned a distinct backing array; expected shared bytes", i)
		}
	}
}

func TestNPMFilterCache_DistinctKeys(t *testing.T) {
	var seen sync.Map
	cache := newNPMFilterCache(30*time.Second, 8)
	// Each call returns a unique slice tagged with the name (read from
	// a wrapping evaluator-free filter).
	var calls atomic.Int32
	cache.filter = func(body []byte, _ npm.VersionEvaluator) ([]byte, []string, error) {
		calls.Add(1)
		out := append([]byte(nil), body...)
		seen.Store(string(body), out)
		return out, nil, nil
	}

	engine := newCacheTestEngine(t)
	for _, name := range []string{"typescript", "next", "react"} {
		art := artifactFor(name, []byte(name))
		if _, _, err := cache.Filter(context.Background(), art, engine); err != nil {
			t.Fatalf("Filter(%q): %v", name, err)
		}
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("inner filter calls = %d, want 3 (one per distinct key)", got)
	}

	// Re-fetch each — all should hit cache.
	for _, name := range []string{"typescript", "next", "react"} {
		art := artifactFor(name, []byte(name))
		body, _, err := cache.Filter(context.Background(), art, engine)
		if err != nil {
			t.Fatalf("re-Filter(%q): %v", name, err)
		}
		if string(body) != name {
			t.Fatalf("Filter(%q) returned %q, want %q", name, string(body), name)
		}
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("inner filter calls after re-fetch = %d, want 3 (no extra misses)", got)
	}
}

func TestNPMFilterCache_LRUEviction(t *testing.T) {
	var calls atomic.Int32
	cache := newNPMFilterCache(30*time.Second, 2)
	cache.filter = func(body []byte, _ npm.VersionEvaluator) ([]byte, []string, error) {
		calls.Add(1)
		return append([]byte(nil), body...), nil, nil
	}

	engine := newCacheTestEngine(t)
	keys := []string{"a", "b", "c"}
	for _, k := range keys {
		art := artifactFor(k, []byte(k))
		if _, _, err := cache.Filter(context.Background(), art, engine); err != nil {
			t.Fatalf("Filter(%q): %v", k, err)
		}
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("inner calls after initial fill = %d, want 3", got)
	}

	// Cache capacity is 2, "a" should have been evicted (oldest).
	cache.mu.Lock()
	_, hasA := cache.items["npm|a"]
	_, hasB := cache.items["npm|b"]
	_, hasC := cache.items["npm|c"]
	size := len(cache.items)
	cache.mu.Unlock()
	if size != 2 {
		t.Fatalf("cache size = %d, want 2", size)
	}
	if hasA {
		t.Fatalf("key %q should have been evicted", "a")
	}
	if !hasB || !hasC {
		t.Fatalf("keys %q and %q should still be cached", "b", "c")
	}

	// Re-fetching "a" should be a miss (recomputed), bumping calls to 4.
	if _, _, err := cache.Filter(context.Background(), artifactFor("a", []byte("a")), engine); err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != 4 {
		t.Fatalf("inner calls after re-fetching evicted key = %d, want 4", got)
	}
}

// TestNPMFilterCache_PreservesNoChangeContract guards the proxy
// invariant that an empty `removed` list signals "no change", letting
// the caller skip body replacement. The cache must surface this state
// faithfully on hits.
func TestNPMFilterCache_PreservesNoChangeContract(t *testing.T) {
	stub := &stubFilter{output: []byte("upstream"), removed: nil}
	cache := newNPMFilterCache(30*time.Second, 8)
	cache.filter = stub.filter

	engine := newCacheTestEngine(t)
	art := artifactFor("typescript", []byte("upstream"))

	for i := 0; i < 3; i++ {
		_, removed, err := cache.Filter(context.Background(), art, engine)
		if err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
		if len(removed) != 0 {
			t.Fatalf("call %d: removed = %v, want empty", i, removed)
		}
	}
	if got := stub.calls.Load(); got != 1 {
		t.Fatalf("inner filter calls = %d, want 1", got)
	}
}

// TestNPMFilterCache_PropagatesError verifies that errors from the
// underlying filter are surfaced without being cached.
func TestNPMFilterCache_PropagatesError(t *testing.T) {
	stub := &stubFilter{err: fmt.Errorf("boom")}
	cache := newNPMFilterCache(30*time.Second, 8)
	cache.filter = stub.filter

	engine := newCacheTestEngine(t)
	art := artifactFor("typescript", []byte("upstream"))

	if _, _, err := cache.Filter(context.Background(), art, engine); err == nil {
		t.Fatal("expected error, got nil")
	}
	// Second call should retry rather than serve a cached error.
	if _, _, err := cache.Filter(context.Background(), art, engine); err == nil {
		t.Fatal("expected error on retry, got nil")
	}
	if got := stub.calls.Load(); got < 2 {
		t.Fatalf("inner filter calls = %d, want >=2 (errors must not be cached)", got)
	}
}
