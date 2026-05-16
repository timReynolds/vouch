package audit

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

// AsyncOpts tunes an AsyncRecorder.
type AsyncOpts struct {
	QueueSize     int           // entries the queue can hold; defaults to 1000
	BatchSize     int           // entries per flush call; defaults to 50
	FlushInterval time.Duration // max wall time between flushes; defaults to 1s
	CloseTimeout  time.Duration // max wait on Close before bail; defaults to 5s
	OnDrop        func(entry Entry)
	Logger        *slog.Logger
}

func (o AsyncOpts) withDefaults() AsyncOpts {
	if o.QueueSize <= 0 {
		o.QueueSize = 1000
	}
	if o.BatchSize <= 0 {
		o.BatchSize = 50
	}
	if o.FlushInterval <= 0 {
		o.FlushInterval = time.Second
	}
	if o.CloseTimeout <= 0 {
		o.CloseTimeout = 5 * time.Second
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return o
}

// AsyncRecorder wraps a Recorder with a bounded queue and a background
// flusher. Record() enqueues non-blockingly; when the queue is full the
// entry is dropped and OnDrop fires (so the metrics package can bump a
// counter). Close() flushes outstanding entries with CloseTimeout.
type AsyncRecorder struct {
	inner Recorder
	queue chan Entry
	opts  AsyncOpts

	wg     sync.WaitGroup
	closed atomic.Bool
}

func NewAsyncRecorder(inner Recorder, opts AsyncOpts) *AsyncRecorder {
	opts = opts.withDefaults()
	r := &AsyncRecorder{
		inner: inner,
		queue: make(chan Entry, opts.QueueSize),
		opts:  opts,
	}
	r.wg.Add(1)
	go r.run()
	return r
}

// Record enqueues entry for asynchronous write. Drops (and invokes
// OnDrop) when the queue is full or the recorder has already been closed.
func (r *AsyncRecorder) Record(_ context.Context, entry Entry) error {
	if r.closed.Load() {
		if r.opts.OnDrop != nil {
			r.opts.OnDrop(entry)
		}
		return nil
	}
	select {
	case r.queue <- entry:
		return nil
	default:
		if r.opts.OnDrop != nil {
			r.opts.OnDrop(entry)
		}
		return nil
	}
}

// HealthCheck delegates to the wrapped recorder when it implements an
// HTTP-style health check. When the inner recorder doesn't support
// HealthCheck (e.g. noop, jsonl), it returns nil — there is nothing to
// probe.
func (r *AsyncRecorder) HealthCheck(ctx context.Context) error {
	type healthChecker interface {
		HealthCheck(context.Context) error
	}
	if hc, ok := r.inner.(healthChecker); ok {
		return hc.HealthCheck(ctx)
	}
	return nil
}

// Close signals the flusher to drain and stop, then waits up to
// CloseTimeout. The inner recorder is closed afterwards.
func (r *AsyncRecorder) Close() error {
	r.closed.Store(true)
	close(r.queue)
	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()
	var firstErr error
	select {
	case <-done:
	case <-time.After(r.opts.CloseTimeout):
		firstErr = errors.New("audit: close timed out flushing async queue")
	}
	if err := r.inner.Close(); err != nil && firstErr == nil {
		return err
	}
	return firstErr
}

func (r *AsyncRecorder) run() {
	defer r.wg.Done()
	ticker := time.NewTicker(r.opts.FlushInterval)
	defer ticker.Stop()
	batch := make([]Entry, 0, r.opts.BatchSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		for _, e := range batch {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := r.inner.Record(ctx, e); err != nil {
				r.opts.Logger.Warn("async audit write failed", "error", err)
			}
			cancel()
		}
		batch = batch[:0]
	}
	for {
		select {
		case entry, ok := <-r.queue:
			if !ok {
				flush()
				return
			}
			batch = append(batch, entry)
			if len(batch) >= r.opts.BatchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}
