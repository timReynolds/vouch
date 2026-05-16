package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// HealthChecker is implemented by dependencies that can be probed for
// readiness. Type-asserted on each registered dependency so noop / in-mem
// implementations don't have to provide a check.
type HealthChecker interface {
	HealthCheck(ctx context.Context) error
}

// ReadinessCheck is the function form, registered against a *Readiness.
type ReadinessCheck func(ctx context.Context) error

// Readiness drives the /readyz endpoint. A background goroutine refreshes
// the result of every registered check on a fixed interval; the handler
// reads the last-known result, never blocking on the dependency itself.
// SIGTERM handling: callers invoke Drain() to flip the handler into
// "503 draining" mode, which lets the load balancer stop sending new
// traffic while in-flight requests finish.
type Readiness struct {
	checks   map[string]ReadinessCheck
	mu       sync.RWMutex
	last     map[string]string // empty string = ok, otherwise error.Error()
	draining atomic.Bool

	checkTimeout time.Duration
	refresh      time.Duration
	logger       *slog.Logger
}

// NewReadiness builds a Readiness with sensible defaults (1s per-check
// timeout, 5s background refresh). A nil logger means slog.Default().
func NewReadiness(logger *slog.Logger) *Readiness {
	if logger == nil {
		logger = slog.Default()
	}
	return &Readiness{
		checks:       map[string]ReadinessCheck{},
		last:         map[string]string{},
		checkTimeout: time.Second,
		refresh:      5 * time.Second,
		logger:       logger,
	}
}

// Register adds a check under the given name. Safe to call before Start.
// Calling Register after Start is allowed but the new check won't be
// included until the next refresh tick.
func (r *Readiness) Register(name string, check ReadinessCheck) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.checks[name] = check
}

// Start runs all checks once synchronously (so the first /readyz request
// doesn't see an empty result), then spawns a goroutine that refreshes
// every r.refresh. The goroutine exits when ctx is canceled.
func (r *Readiness) Start(ctx context.Context) {
	r.runOnce(ctx)
	go func() {
		ticker := time.NewTicker(r.refresh)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				r.runOnce(ctx)
			}
		}
	}()
}

func (r *Readiness) runOnce(parent context.Context) {
	r.mu.RLock()
	snapshot := make(map[string]ReadinessCheck, len(r.checks))
	for name, fn := range r.checks {
		snapshot[name] = fn
	}
	r.mu.RUnlock()

	results := make(map[string]string, len(snapshot))
	for name, fn := range snapshot {
		ctx, cancel := context.WithTimeout(parent, r.checkTimeout)
		err := fn(ctx)
		cancel()
		if err != nil {
			results[name] = err.Error()
			r.logger.Warn("readiness check failed", "check", name, "error", err)
		} else {
			results[name] = ""
		}
	}

	r.mu.Lock()
	r.last = results
	r.mu.Unlock()
}

// Drain flips the handler into draining mode. /readyz returns 503 from
// this point forward; livenessProbe (/livez) is unaffected so the pod is
// not killed while requests finish.
func (r *Readiness) Drain() {
	r.draining.Store(true)
}

// Handler serves /readyz. Returns 200 + JSON when all checks last
// succeeded; 503 + JSON otherwise.
func (r *Readiness) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.draining.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "draining"})
			return
		}
		r.mu.RLock()
		last := make(map[string]string, len(r.last))
		for k, v := range r.last {
			last[k] = v
		}
		r.mu.RUnlock()

		ready := true
		failures := map[string]string{}
		names := make([]string, 0, len(last))
		for name := range last {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if last[name] != "" {
				ready = false
				failures[name] = last[name]
			}
		}
		if !ready {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":   "not_ready",
				"failures": failures,
			})
			return
		}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ready", "checks": names})
	})
}
