package audit

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type stubRecorder struct {
	mu      sync.Mutex
	written []Entry
	delay   time.Duration
	err     error
}

func (s *stubRecorder) Record(_ context.Context, e Entry) error {
	if s.delay > 0 {
		time.Sleep(s.delay)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.written = append(s.written, e)
	return s.err
}

func (s *stubRecorder) Close() error { return nil }

func (s *stubRecorder) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.written)
}

func TestAsyncRecorder_FlushesEntries(t *testing.T) {
	inner := &stubRecorder{}
	r := NewAsyncRecorder(inner, AsyncOpts{
		QueueSize:     8,
		BatchSize:     2,
		FlushInterval: 20 * time.Millisecond,
	})

	for i := 0; i < 5; i++ {
		if err := r.Record(context.Background(), Entry{ID: "id"}); err != nil {
			t.Fatalf("Record %d: %v", i, err)
		}
	}
	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := inner.count(); got != 5 {
		t.Errorf("inner.count = %d, want 5", got)
	}
}

func TestAsyncRecorder_DropsOnFullQueue(t *testing.T) {
	inner := &stubRecorder{delay: 100 * time.Millisecond}
	var dropped atomic.Int64
	r := NewAsyncRecorder(inner, AsyncOpts{
		QueueSize:     1,
		BatchSize:     1,
		FlushInterval: 5 * time.Millisecond,
		OnDrop:        func(Entry) { dropped.Add(1) },
	})

	// Quickly enqueue more than the queue can hold while the slow inner
	// is still processing.
	for i := 0; i < 50; i++ {
		_ = r.Record(context.Background(), Entry{ID: "x"})
	}
	if dropped.Load() == 0 {
		t.Error("expected at least one drop with a saturated queue")
	}
	_ = r.Close()
}

type healthyStubRecorder struct {
	stubRecorder
	healthErr error
}

func (s *healthyStubRecorder) HealthCheck(_ context.Context) error {
	return s.healthErr
}

func TestAsyncRecorder_HealthCheckForwarding(t *testing.T) {
	// Compile-time assertion that *AsyncRecorder satisfies the
	// structural HealthChecker interface used by the HTTP server.
	var _ interface {
		HealthCheck(context.Context) error
	} = (*AsyncRecorder)(nil)

	t.Run("forwards to inner when implemented", func(t *testing.T) {
		sentinel := errors.New("db unavailable")
		inner := &healthyStubRecorder{healthErr: sentinel}
		r := NewAsyncRecorder(inner, AsyncOpts{})
		t.Cleanup(func() { _ = r.Close() })

		if err := r.HealthCheck(context.Background()); !errors.Is(err, sentinel) {
			t.Errorf("HealthCheck = %v, want %v", err, sentinel)
		}
	})

	t.Run("returns nil when inner does not implement HealthCheck", func(t *testing.T) {
		inner := &stubRecorder{}
		r := NewAsyncRecorder(inner, AsyncOpts{})
		t.Cleanup(func() { _ = r.Close() })

		if err := r.HealthCheck(context.Background()); err != nil {
			t.Errorf("HealthCheck = %v, want nil", err)
		}
	})
}

func TestAsyncRecorder_CloseTimesOut(t *testing.T) {
	inner := &stubRecorder{delay: 5 * time.Second, err: errors.New("slow")}
	r := NewAsyncRecorder(inner, AsyncOpts{
		QueueSize:    10,
		CloseTimeout: 50 * time.Millisecond,
	})
	for i := 0; i < 5; i++ {
		_ = r.Record(context.Background(), Entry{ID: "x"})
	}
	start := time.Now()
	err := r.Close()
	elapsed := time.Since(start)
	if elapsed > time.Second {
		t.Errorf("Close should respect CloseTimeout, took %s", elapsed)
	}
	if err == nil {
		t.Error("expected timeout error from Close")
	}
}
