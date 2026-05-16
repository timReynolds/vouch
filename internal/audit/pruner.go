package audit

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"time"
)

// pruneBatchSize bounds the rows deleted per DELETE statement. Smaller
// batches keep individual transactions short — critical on managed
// Postgres tiers where long transactions block autovacuum and starve
// concurrent writers. 10k is a pragmatic balance: large enough to keep
// per-batch overhead low, small enough that a single batch on a
// well-indexed audit_log finishes in ~100ms.
const pruneBatchSize = 10000

// PruneMetrics is the optional metrics sink the pruner notifies after
// each successful prune pass. The concrete implementation lives in
// internal/metrics; defined here as an interface so the audit package
// stays free of a metrics-package dependency.
type PruneMetrics interface {
	RecordAuditPruned(driver string, rows int64)
}

// prunerDB is the minimal database surface the pruner needs. Defined
// here so tests can substitute a tiny fake without spinning up a real
// Postgres or pulling in a mocking dependency. *sql.DB satisfies it
// automatically.
type prunerDB interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// Pruner periodically deletes audit_log rows older than the configured
// retention window. Use only with a PostgresRecorder; the pruner is a
// no-op for other drivers and main wires it accordingly.
//
// Failures are non-fatal: a DB outage logs at ERROR but never panics,
// and the ticker keeps running so transient errors self-recover.
type Pruner struct {
	db        prunerDB
	retention time.Duration
	interval  time.Duration
	logger    *slog.Logger
	metrics   PruneMetrics
}

// NewPruner constructs a Pruner. retention is the rows-younger-than
// window kept (e.g. 90*24h); interval is the cadence at which Start
// kicks off a prune pass (e.g. 1h). A nil logger falls back to
// slog.Default. A nil pool returns nil — callers should guard on driver
// type so this is unreachable in normal wiring.
func NewPruner(db *sql.DB, retention time.Duration, interval time.Duration, logger *slog.Logger) *Pruner {
	if db == nil {
		return nil
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Pruner{
		db:        db,
		retention: retention,
		interval:  interval,
		logger:    logger,
	}
}

// WithMetrics attaches a metrics sink. Returns p for chaining. Safe to
// call before Start; no effect once the background goroutine is
// already running for a previous metrics value (the sink is read on
// every pass so a swap before Start is fine).
func (p *Pruner) WithMetrics(m PruneMetrics) *Pruner {
	if p == nil {
		return p
	}
	p.metrics = m
	return p
}

// Start kicks off the background goroutine and returns immediately.
// The goroutine runs Prune on every tick of interval until ctx is
// cancelled. Safe to call once; a second call would spawn a duplicate
// goroutine.
func (p *Pruner) Start(ctx context.Context) {
	if p == nil {
		return
	}
	if p.retention <= 0 || p.interval <= 0 {
		// Defensive: main only constructs a Pruner when retention > 0,
		// but a zero interval would tight-loop the goroutine. Bail out
		// silently rather than misbehave.
		return
	}
	go p.loop(ctx)
}

func (p *Pruner) loop(ctx context.Context) {
	// Run once up front so a fresh process with a populated table
	// doesn't have to wait a full interval before the first prune.
	if _, err := p.Prune(ctx); err != nil && !errors.Is(err, context.Canceled) {
		p.logger.Error("audit pruner: initial pass failed", "error", err)
	}
	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := p.Prune(ctx); err != nil && !errors.Is(err, context.Canceled) {
				p.logger.Error("audit pruner: pass failed", "error", err)
			}
		}
	}
}

// Prune runs one synchronous pruning pass. Returns the total rows
// deleted across batches and any error from the underlying DELETE.
// Exposed for tests; production callers use Start.
//
// Each pass repeatedly executes a bounded DELETE (pruneBatchSize rows
// at a time) until a batch returns zero rows, then exits. Bounding
// each transaction keeps lock-hold time short on Postgres so
// autovacuum and concurrent inserters aren't starved.
func (p *Pruner) Prune(ctx context.Context) (int64, error) {
	if p == nil || p.db == nil {
		return 0, nil
	}
	cutoff := time.Now().Add(-p.retention)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		// Use a CTE to bound the DELETE: the inner SELECT picks at most
		// pruneBatchSize rows older than cutoff, and the outer DELETE
		// removes exactly those. Postgres optimizer handles this well
		// because served_at is indexed; the LIMIT keeps the
		// transaction short.
		const stmt = `DELETE FROM audit_log WHERE id IN (
			SELECT id FROM audit_log WHERE served_at < $1 LIMIT $2
		)`
		res, err := p.db.ExecContext(ctx, stmt, cutoff, pruneBatchSize)
		if err != nil {
			return total, err
		}
		rows, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += rows
		if rows < pruneBatchSize {
			break
		}
	}
	if total > 0 {
		p.logger.Info("audit pruner: deleted rows", "rows", total, "cutoff", cutoff.Format(time.RFC3339))
		if p.metrics != nil {
			p.metrics.RecordAuditPruned("postgres", total)
		}
	}
	return total, nil
}
