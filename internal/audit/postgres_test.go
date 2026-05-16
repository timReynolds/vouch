package audit

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/timreynolds/vouch/internal/core"
)

// TestPostgresInsertIncludesStatusCode is a fast, dependency-free guard
// that the canonical INSERT statement names a status_code column and
// references the corresponding $16 placeholder. Catches drift where the
// migration adds the column but the recorder forgets to set it (or vice
// versa) without needing a live database.
func TestPostgresInsertIncludesStatusCode(t *testing.T) {
	if !strings.Contains(postgresInsertAuditLog, "status_code") {
		t.Fatalf("INSERT statement missing status_code column:\n%s", postgresInsertAuditLog)
	}
	if !strings.Contains(postgresInsertAuditLog, "$16") {
		t.Fatalf("INSERT statement missing $16 placeholder for status_code:\n%s", postgresInsertAuditLog)
	}
	// status_code must appear before trace_id in the column list so the
	// positional args match the Record() call site.
	cols := postgresInsertAuditLog
	statusIdx := strings.Index(cols, "status_code")
	traceIdx := strings.Index(cols, "trace_id")
	if statusIdx < 0 || traceIdx < 0 || statusIdx > traceIdx {
		t.Fatalf("status_code must precede trace_id in column list:\n%s", cols)
	}
}

// TestPostgresInsertIncludesMethod is a fast, dependency-free guard that
// the canonical INSERT statement names a method column and references
// the corresponding $17 placeholder. Catches drift where the migration
// adds the column but the recorder forgets to set it (or vice versa)
// without needing a live database.
func TestPostgresInsertIncludesMethod(t *testing.T) {
	if !strings.Contains(postgresInsertAuditLog, "method") {
		t.Fatalf("INSERT statement missing method column:\n%s", postgresInsertAuditLog)
	}
	if !strings.Contains(postgresInsertAuditLog, "$17") {
		t.Fatalf("INSERT statement missing $17 placeholder for method:\n%s", postgresInsertAuditLog)
	}
	// method must appear after trace_id in the column list so positional
	// args match the Record() call site.
	cols := postgresInsertAuditLog
	methodIdx := strings.Index(cols, "method")
	traceIdx := strings.Index(cols, "trace_id")
	if methodIdx < 0 || traceIdx < 0 || methodIdx < traceIdx {
		t.Fatalf("method must follow trace_id in column list:\n%s", cols)
	}
}

// TestPostgresRecorder_RecordsMethod is an opt-in round-trip test against
// a real Postgres instance. Skipped unless VOUCH_TEST_PG_DSN is set so CI
// without a DB still passes. When the DSN is provided, migrations run
// against the target schema and the inserted row is queried back to
// confirm method persists.
func TestPostgresRecorder_RecordsMethod(t *testing.T) {
	dsn := os.Getenv("VOUCH_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("VOUCH_TEST_PG_DSN not set; skipping Postgres round-trip test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := RunMigrations(ctx, dsn); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}
	rec, err := NewPostgresRecorder(ctx, dsn, PostgresOpts{})
	if err != nil {
		t.Fatalf("NewPostgresRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	id := "audit-method-test-" + time.Now().UTC().Format("20060102T150405.000000000")
	entry := Entry{
		ID:             id,
		ServedAt:       time.Now().UTC(),
		ClientIdentity: "test",
		Method:         "HEAD",
		Ecosystem:      "npm",
		Package:        "is-number",
		Version:        "7.0.0",
		RequestKind:    core.RequestKindBlob,
		PolicyDecision: core.PolicyAllow,
		PolicyReason:   "ok",
		Verification:   core.VerificationResult{Hash: core.VerificationOK, Provenance: core.VerificationNotRequired},
		CacheOutcome:   core.CacheOutcomeHitCold,
		StatusCode:     200,
	}
	if err := rec.Record(ctx, entry); err != nil {
		t.Fatalf("Record: %v", err)
	}

	var got string
	if err := rec.db.QueryRowContext(ctx, `select method from audit_log where id = $1`, id).Scan(&got); err != nil {
		t.Fatalf("query back: %v", err)
	}
	if got != "HEAD" {
		t.Fatalf("method = %q, want HEAD", got)
	}
	if _, err := rec.db.ExecContext(ctx, `delete from audit_log where id = $1`, id); err != nil {
		t.Logf("cleanup: %v", err)
	}
}

// TestPostgresRecorder_RecordsStatusCode is an opt-in round-trip test
// against a real Postgres instance. Skipped unless VOUCH_TEST_PG_DSN is
// set so CI without a DB still passes. When the DSN is provided, the
// migrations run against the target schema (so the table+column exist)
// and the inserted row is queried back to confirm status_code persists.
func TestPostgresRecorder_RecordsStatusCode(t *testing.T) {
	dsn := os.Getenv("VOUCH_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("VOUCH_TEST_PG_DSN not set; skipping Postgres round-trip test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := RunMigrations(ctx, dsn); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}
	rec, err := NewPostgresRecorder(ctx, dsn, PostgresOpts{})
	if err != nil {
		t.Fatalf("NewPostgresRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	id := "audit-status-test-" + time.Now().UTC().Format("20060102T150405.000000000")
	entry := Entry{
		ID:             id,
		ServedAt:       time.Now().UTC(),
		ClientIdentity: "test",
		Ecosystem:      "npm",
		Package:        "is-number",
		Version:        "7.0.0",
		RequestKind:    core.RequestKindBlob,
		PolicyDecision: core.PolicyAllow,
		PolicyReason:   "ok",
		Verification:   core.VerificationResult{Hash: core.VerificationOK, Provenance: core.VerificationNotRequired},
		CacheOutcome:   core.CacheOutcomeHitCold,
		StatusCode:     206,
	}
	if err := rec.Record(ctx, entry); err != nil {
		t.Fatalf("Record: %v", err)
	}

	var got int
	if err := rec.db.QueryRowContext(ctx, `select status_code from audit_log where id = $1`, id).Scan(&got); err != nil {
		t.Fatalf("query back: %v", err)
	}
	if got != 206 {
		t.Fatalf("status_code = %d, want 206", got)
	}
	if _, err := rec.db.ExecContext(ctx, `delete from audit_log where id = $1`, id); err != nil {
		t.Logf("cleanup: %v", err)
	}
}
