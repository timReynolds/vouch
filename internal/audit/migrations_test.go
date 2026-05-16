package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestEmbeddedMigrationsMatchRoot guards against drift between the
// canonical migrations/ directory at the repo root (used by external
// tools, docs, README references) and the embedded copy under
// internal/audit/migrations (used by RunMigrations).
func TestEmbeddedMigrationsMatchRoot(t *testing.T) {
	rootDir := filepath.Join("..", "..", "migrations")
	rootEntries, err := os.ReadDir(rootDir)
	if err != nil {
		t.Fatalf("read root migrations: %v", err)
	}
	rootNames := make(map[string]struct{})
	for _, e := range rootEntries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		rootNames[name] = struct{}{}
		root, err := os.ReadFile(filepath.Join(rootDir, e.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		embedded, err := migrationsFS.ReadFile("migrations/" + name)
		if err != nil {
			t.Errorf("embedded missing %s: %v", name, err)
			continue
		}
		if string(root) != string(embedded) {
			t.Errorf("embedded migrations/%s differs from migrations/%s at repo root", name, name)
		}
	}
	embeddedEntries, err := migrationsFS.ReadDir("migrations")
	if err != nil {
		t.Fatalf("read embedded migrations: %v", err)
	}
	for _, e := range embeddedEntries {
		if e.IsDir() {
			continue
		}
		if _, ok := rootNames[e.Name()]; !ok {
			t.Errorf("embedded migrations/%s has no matching migration at repo root", e.Name())
		}
	}
}

func TestListMigrations(t *testing.T) {
	m, err := listMigrations()
	if err != nil {
		t.Fatalf("listMigrations: %v", err)
	}
	if len(m) == 0 {
		t.Fatal("expected at least one embedded migration")
	}
	// Versions must be strictly increasing.
	for i := 1; i < len(m); i++ {
		if m[i].version <= m[i-1].version {
			t.Errorf("migration versions not strictly increasing: %d after %d", m[i].version, m[i-1].version)
		}
	}
}

// TestInitialMigrationEmbedded confirms the squashed initial migration
// creates the full fresh-database schema.
func TestInitialMigrationEmbedded(t *testing.T) {
	m, err := listMigrations()
	if err != nil {
		t.Fatalf("listMigrations: %v", err)
	}
	var found *migration
	for i := range m {
		if m[i].version == 1 {
			found = &m[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("migration 000001 not found among %d embedded migrations", len(m))
	}
	body := string(found.sql)
	for _, want := range []string{
		"audit_log",
		"status_code",
		"audit_log_status_code_idx",
		"method",
		"audit_log_method_idx",
		"where method",
		"package_trust_state",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("migration 000001 missing %q:\n%s", want, body)
		}
	}
}

// TestMigrationsApplyAgainstFreshDB runs the squashed migration set against
// a real Postgres instance (opt-in via VOUCH_TEST_PG_DSN) and checks
// that the full audit_log schema lands. Skipped when the DSN is not provided.
func TestMigrationsApplyAgainstFreshDB(t *testing.T) {
	dsn := os.Getenv("VOUCH_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("VOUCH_TEST_PG_DSN not set; skipping Postgres migration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := RunMigrations(ctx, dsn); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}
	// Running again must be a no-op.
	if err := RunMigrations(ctx, dsn); err != nil {
		t.Fatalf("RunMigrations (re-run): %v", err)
	}
	rec, err := NewPostgresRecorder(ctx, dsn, PostgresOpts{})
	if err != nil {
		t.Fatalf("NewPostgresRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	var n int
	if err := rec.db.QueryRowContext(ctx, `select count(*) from information_schema.columns where table_name = 'audit_log' and column_name = 'status_code'`).Scan(&n); err != nil {
		t.Fatalf("query column: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected exactly one status_code column on audit_log, got %d", n)
	}
	var m int
	if err := rec.db.QueryRowContext(ctx, `select count(*) from information_schema.columns where table_name = 'audit_log' and column_name = 'method'`).Scan(&m); err != nil {
		t.Fatalf("query column: %v", err)
	}
	if m != 1 {
		t.Fatalf("expected exactly one method column on audit_log, got %d", m)
	}
	// Confirm the squashed initial migration is recorded.
	rows, err := rec.db.QueryContext(ctx, `select version from schema_migrations order by version asc`)
	if err != nil {
		t.Fatalf("query schema_migrations: %v", err)
	}
	defer rows.Close()
	var versions []int
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			t.Fatalf("scan schema_migrations: %v", err)
		}
		versions = append(versions, v)
	}
	if len(versions) != 1 || versions[0] != 1 {
		t.Fatalf("expected only squashed initial migration version 1, got %v", versions)
	}
}
