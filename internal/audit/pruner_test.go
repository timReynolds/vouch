package audit

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"os"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

// fakeResult is the sql.Result returned by fakeDB. RowsAffected is the
// only method the pruner consults.
type fakeResult struct{ rows int64 }

func (f fakeResult) LastInsertId() (int64, error) { return 0, nil }
func (f fakeResult) RowsAffected() (int64, error) { return f.rows, nil }

// fakeDB satisfies the prunerDB interface in-memory so we can exercise
// non-Postgres paths (batching, error propagation, context handling)
// without needing a real database.
type fakeDB struct {
	calls atomic.Int64
	// rowsPerCall is the rows-affected each ExecContext returns, in
	// order. After the slice is exhausted the call yields 0 rows.
	rowsPerCall []int64
	err         error
}

func (f *fakeDB) ExecContext(_ context.Context, _ string, _ ...any) (sql.Result, error) {
	if f.err != nil {
		return nil, f.err
	}
	i := f.calls.Add(1) - 1
	if int(i) >= len(f.rowsPerCall) {
		return fakeResult{rows: 0}, nil
	}
	return fakeResult{rows: f.rowsPerCall[int(i)]}, nil
}

// silentLogger returns a logger that discards output so test runs stay
// quiet but the pruner still exercises its log-path codepaths.
func silentLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// TestPruner_PruneStopsAtShortBatch verifies that Prune issues
// successive batched DELETEs until one returns fewer rows than the
// batch cap, then exits. Without that termination condition the pass
// would loop forever on an empty table.
func TestPruner_PruneStopsAtShortBatch(t *testing.T) {
	db := &fakeDB{rowsPerCall: []int64{pruneBatchSize, pruneBatchSize, 42}}
	p := &Pruner{
		db:        db,
		retention: 24 * time.Hour,
		interval:  time.Hour,
		logger:    silentLogger(),
	}
	total, err := p.Prune(context.Background())
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	wantTotal := int64(pruneBatchSize)*2 + 42
	if total != wantTotal {
		t.Fatalf("total = %d, want %d", total, wantTotal)
	}
	if got := db.calls.Load(); got != 3 {
		t.Fatalf("ExecContext calls = %d, want 3", got)
	}
}

// TestPruner_PruneEmptyTable confirms a single DELETE returning zero
// terminates the pass without further work. Important because the
// pruner runs hourly forever — an idle table must be cheap.
func TestPruner_PruneEmptyTable(t *testing.T) {
	db := &fakeDB{rowsPerCall: nil}
	p := &Pruner{db: db, retention: 24 * time.Hour, interval: time.Hour, logger: silentLogger()}
	total, err := p.Prune(context.Background())
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if total != 0 {
		t.Fatalf("total = %d, want 0", total)
	}
	if got := db.calls.Load(); got != 1 {
		t.Fatalf("ExecContext calls = %d, want 1", got)
	}
}

// TestPruner_NonFatalError asserts a failing DELETE surfaces as an
// error without panicking and without partially committing — the
// caller (Pruner.loop) is responsible for logging and retrying on the
// next tick.
func TestPruner_NonFatalError(t *testing.T) {
	wantErr := errors.New("connection refused")
	db := &fakeDB{err: wantErr}
	p := &Pruner{db: db, retention: 24 * time.Hour, interval: time.Hour, logger: silentLogger()}
	rows, err := p.Prune(context.Background())
	if !errors.Is(err, wantErr) {
		t.Fatalf("err = %v, want %v", err, wantErr)
	}
	if rows != 0 {
		t.Fatalf("rows = %d, want 0", rows)
	}
}

// TestPruner_ClosedPoolReturnsError uses a closed real *sql.DB to
// confirm the pruner returns the driver-level error rather than
// panicking. This is the production failure mode when Postgres is
// unreachable.
func TestPruner_ClosedPoolReturnsError(t *testing.T) {
	// Open a pgx connection to a bogus DSN, then close it immediately.
	// sql.Open is lazy so no connection is attempted; Close marks the
	// pool closed and ExecContext returns sql.ErrConnDone.
	db, err := sql.Open("pgx", "postgres://localhost/doesnotexist?sslmode=disable")
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	_ = db.Close()
	p := NewPruner(db, 24*time.Hour, time.Hour, silentLogger())
	if p == nil {
		t.Fatal("NewPruner returned nil")
	}
	_, err = p.Prune(context.Background())
	if err == nil {
		t.Fatal("expected error from closed pool, got nil")
	}
}

// TestPruner_StartCancels asserts the background goroutine exits
// promptly when its context is cancelled. A leaked pruner goroutine in
// production would keep a *sql.DB pinned past shutdown.
func TestPruner_StartCancels(t *testing.T) {
	db := &fakeDB{}
	p := &Pruner{db: db, retention: 24 * time.Hour, interval: 50 * time.Millisecond, logger: silentLogger()}
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() {
		p.loop(ctx)
		close(done)
	}()

	// Let the loop run at least one tick so we know it's live.
	time.Sleep(75 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("pruner goroutine did not exit within 2s of context cancel")
	}
}

// TestPruner_StartRespectsZeroInterval guards against a config combo
// (retention > 0, interval == 0) that would tight-loop a goroutine.
// Start must bail out instead of spawning the loop.
func TestPruner_StartRespectsZeroInterval(t *testing.T) {
	db := &fakeDB{}
	p := &Pruner{db: db, retention: 24 * time.Hour, interval: 0, logger: silentLogger()}
	// Cancellable context so Start can't accidentally win — but the
	// expectation is no goroutine starts at all.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p.Start(ctx)
	time.Sleep(20 * time.Millisecond)
	if got := db.calls.Load(); got != 0 {
		t.Fatalf("ExecContext called %d times with zero interval; expected 0", got)
	}
}

// recordingMetrics captures RecordAuditPruned invocations so the
// driver-label and rows-total can be asserted without depending on
// Prometheus internals.
type recordingMetrics struct {
	driver string
	rows   int64
	calls  int
}

func (r *recordingMetrics) RecordAuditPruned(driver string, rows int64) {
	r.driver = driver
	r.rows += rows
	r.calls++
}

// TestPruner_RecordsMetric confirms a non-zero prune pass notifies the
// metrics sink with driver="postgres" and the row count. Zero-row
// passes must NOT bump the counter (else dashboards mistake idle hours
// for active deletions).
func TestPruner_RecordsMetric(t *testing.T) {
	db := &fakeDB{rowsPerCall: []int64{42}}
	m := &recordingMetrics{}
	p := &Pruner{db: db, retention: 24 * time.Hour, interval: time.Hour, logger: silentLogger(), metrics: m}
	if _, err := p.Prune(context.Background()); err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if m.calls != 1 || m.driver != "postgres" || m.rows != 42 {
		t.Fatalf("metrics state = %+v, want {driver=postgres rows=42 calls=1}", m)
	}

	// Second pass: empty table — must NOT bump the counter.
	db2 := &fakeDB{}
	p2 := &Pruner{db: db2, retention: 24 * time.Hour, interval: time.Hour, logger: silentLogger(), metrics: m}
	if _, err := p2.Prune(context.Background()); err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if m.calls != 1 {
		t.Fatalf("metrics calls after zero-row pass = %d, want 1", m.calls)
	}
}

// TestPruner_DeletesOldRows is the round-trip test against a real
// Postgres. Skipped unless VOUCH_TEST_PG_DSN is set so CI without a DB
// still passes. When the DSN is provided, the test inserts a mix of
// old + recent rows, runs Prune once, and asserts only the recent ones
// remain.
func TestPruner_DeletesOldRows(t *testing.T) {
	dsn := os.Getenv("VOUCH_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("VOUCH_TEST_PG_DSN not set; skipping Postgres round-trip test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := RunMigrations(ctx, dsn); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}
	rec, err := NewPostgresRecorder(ctx, dsn, PostgresOpts{})
	if err != nil {
		t.Fatalf("NewPostgresRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	prefix := "audit-prune-test-" + time.Now().UTC().Format("20060102T150405.000000000")
	// Insert 3 old rows + 2 fresh rows directly so we control served_at.
	db := rec.DB()
	for i, age := range []time.Duration{48 * time.Hour, 72 * time.Hour, 96 * time.Hour} {
		_, err := db.ExecContext(ctx, `insert into audit_log
			(id, served_at, client_identity, ecosystem, package, version, request_kind,
			 policy_decision, policy_reason, verification, cache_outcome, upstream_ms, status_code, method)
			values ($1, now() - $2::interval, 'test', 'npm', 'p', 'v', 'blob',
			 'allow', 'ok', '{}'::jsonb, 'hit_cold', 0, 200, 'GET')`,
			prefix+"-old-"+itoa(i), age.String())
		if err != nil {
			t.Fatalf("insert old %d: %v", i, err)
		}
	}
	for i := 0; i < 2; i++ {
		_, err := db.ExecContext(ctx, `insert into audit_log
			(id, served_at, client_identity, ecosystem, package, version, request_kind,
			 policy_decision, policy_reason, verification, cache_outcome, upstream_ms, status_code, method)
			values ($1, now(), 'test', 'npm', 'p', 'v', 'blob',
			 'allow', 'ok', '{}'::jsonb, 'hit_cold', 0, 200, 'GET')`,
			prefix+"-new-"+itoa(i))
		if err != nil {
			t.Fatalf("insert new %d: %v", i, err)
		}
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `delete from audit_log where id like $1`, prefix+"-%")
	})

	p := NewPruner(db, 24*time.Hour, time.Hour, silentLogger())
	deleted, err := p.Prune(ctx)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if deleted != 3 {
		t.Fatalf("deleted = %d, want 3", deleted)
	}
	var remaining int
	if err := db.QueryRowContext(ctx, `select count(*) from audit_log where id like $1`, prefix+"-%").Scan(&remaining); err != nil {
		t.Fatalf("count: %v", err)
	}
	if remaining != 2 {
		t.Fatalf("remaining rows = %d, want 2", remaining)
	}
}

// TestPruner_BatchSize verifies the multi-batch loop against a real
// Postgres: insert pruneBatchSize*2 + 500 stale rows, run Prune, and
// confirm all are deleted across multiple DELETE statements. Opt-in
// via VOUCH_TEST_PG_DSN; slow.
func TestPruner_BatchSize(t *testing.T) {
	dsn := os.Getenv("VOUCH_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("VOUCH_TEST_PG_DSN not set; skipping Postgres batch-size test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	if err := RunMigrations(ctx, dsn); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}
	rec, err := NewPostgresRecorder(ctx, dsn, PostgresOpts{})
	if err != nil {
		t.Fatalf("NewPostgresRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	db := rec.DB()

	prefix := "audit-prune-batch-" + time.Now().UTC().Format("20060102T150405.000000000")
	total := pruneBatchSize*2 + 500
	// Use generate_series for a single fast insert. served_at is set
	// well outside the 1-day retention window.
	_, err = db.ExecContext(ctx, `insert into audit_log
		(id, served_at, client_identity, ecosystem, package, version, request_kind,
		 policy_decision, policy_reason, verification, cache_outcome, upstream_ms, status_code, method)
		select $1 || '-' || g, now() - interval '7 days', 'test', 'npm', 'p', 'v', 'blob',
		 'allow', 'ok', '{}'::jsonb, 'hit_cold', 0, 200, 'GET'
		from generate_series(1, $2) g`, prefix, total)
	if err != nil {
		t.Fatalf("bulk insert: %v", err)
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `delete from audit_log where id like $1`, prefix+"-%")
	})

	p := NewPruner(db, 24*time.Hour, time.Hour, silentLogger())
	deleted, err := p.Prune(ctx)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if int(deleted) != total {
		t.Fatalf("deleted = %d, want %d", deleted, total)
	}
}

// itoa is a tiny stdlib-free int-to-string helper for test IDs so we
// don't drag strconv into the file just for one call site.
func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	neg := i < 0
	if neg {
		i = -i
	}
	var b [20]byte
	pos := len(b)
	for i > 0 {
		pos--
		b[pos] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		pos--
		b[pos] = '-'
	}
	return string(b[pos:])
}
