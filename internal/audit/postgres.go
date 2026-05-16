package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	otelpkg "github.com/timreynolds/vouch/internal/otel"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
)

type PostgresRecorder struct {
	db *sql.DB
}

// postgresInsertAuditLog is the canonical INSERT statement for audit_log.
// Exposed at package scope so tests can assert column ordering without
// touching a live database.
const postgresInsertAuditLog = `
insert into audit_log (
    id, served_at, client_identity, ecosystem, package, version, request_kind,
    artifact_sha256, native_digest, policy_decision, policy_reason, verification,
    cache_outcome, upstream_ms, status_code, trace_id, method
) values (
    $1, $2, $3, $4, $5, $6, $7,
    $8, $9, $10, $11, $12,
    $13, $14, $15, $16, $17
)`

// PostgresOpts tunes the connection pool. Zero values fall back to
// pgx/database/sql defaults; recommended for HA: MaxOpenConns=20,
// MaxIdleConns=5, ConnMaxIdleTime=5m.
type PostgresOpts struct {
	MaxOpenConns    int
	MaxIdleConns    int
	ConnMaxIdleTime time.Duration
}

func NewPostgresRecorder(ctx context.Context, dsn string, opts PostgresOpts) (*PostgresRecorder, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	if opts.MaxOpenConns > 0 {
		db.SetMaxOpenConns(opts.MaxOpenConns)
	}
	if opts.MaxIdleConns > 0 {
		db.SetMaxIdleConns(opts.MaxIdleConns)
	}
	if opts.ConnMaxIdleTime > 0 {
		db.SetConnMaxIdleTime(opts.ConnMaxIdleTime)
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &PostgresRecorder{db: db}, nil
}

func (r *PostgresRecorder) Record(ctx context.Context, entry Entry) error {
	ctx, span := otel.Tracer(otelpkg.TracerName).Start(ctx, "audit.record.postgres")
	defer span.End()
	span.SetAttributes(
		attribute.String("vouch.ecosystem", entry.Ecosystem),
		attribute.String("vouch.package", entry.Package),
		attribute.String("vouch.version", entry.Version),
	)
	if entry.TraceID == "" {
		if traceID := traceIDFromContext(ctx); traceID != "" {
			entry.TraceID = traceID
		}
	}

	verification, err := json.Marshal(entry.Verification)
	if err != nil {
		span.RecordError(err)
		return err
	}
	_, err = r.db.ExecContext(ctx, postgresInsertAuditLog,
		entry.ID,
		entry.ServedAt,
		entry.ClientIdentity,
		entry.Ecosystem,
		entry.Package,
		entry.Version,
		string(entry.RequestKind),
		nullString(entry.ArtifactSHA256),
		nullString(entry.NativeDigest),
		string(entry.PolicyDecision),
		entry.PolicyReason,
		verification,
		string(entry.CacheOutcome),
		entry.UpstreamMS,
		entry.StatusCode,
		nullString(entry.TraceID),
		entry.Method,
	)
	if err != nil {
		span.RecordError(err)
	}
	return err
}

func (r *PostgresRecorder) Close() error {
	return r.db.Close()
}

// DB exposes the underlying *sql.DB so auxiliary components (e.g. the
// retention pruner) can share the same connection pool without
// reopening it. Callers must not close the returned handle — Close() on
// the recorder owns its lifecycle.
func (r *PostgresRecorder) DB() *sql.DB {
	return r.db
}

// HealthCheck pings the underlying database. Satisfies
// server.HealthChecker so the readiness probe can report DB outages.
func (r *PostgresRecorder) HealthCheck(ctx context.Context) error {
	return r.db.PingContext(ctx)
}

func nullString(value string) sql.NullString {
	return sql.NullString{String: value, Valid: value != ""}
}
