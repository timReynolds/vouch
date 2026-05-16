package truststate

import (
	"context"
	"database/sql"
	"errors"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

// PostgresStore persists per-package best trust state in the
// package_trust_state table (see migrations/000001_audit_log.sql).
type PostgresStore struct {
	db *sql.DB
}

func NewPostgresStore(ctx context.Context, dsn string) (*PostgresStore, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &PostgresStore{db: db}, nil
}

func (s *PostgresStore) Get(ctx context.Context, ecosystem, name string) (Snapshot, error) {
	row := s.db.QueryRowContext(ctx, `
select best_trust_level, best_trust_version, best_trust_observed_at
from package_trust_state
where ecosystem = $1 and package = $2`,
		ecosystem, name,
	)
	var snap Snapshot
	if err := row.Scan(&snap.Level, &snap.Version, &snap.ObservedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Snapshot{}, nil
		}
		return Snapshot{}, err
	}
	snap.Found = true
	return snap, nil
}

func (s *PostgresStore) Upsert(ctx context.Context, ecosystem, name, version string, level int, observedAt time.Time) error {
	_, err := s.db.ExecContext(ctx, `
insert into package_trust_state (
    ecosystem, package, best_trust_level, best_trust_version, best_trust_observed_at,
    last_seen_version, last_seen_at
) values ($1, $2, $3, $4, $5, $4, $5)
on conflict (ecosystem, package) do update set
    best_trust_level = greatest(package_trust_state.best_trust_level, excluded.best_trust_level),
    best_trust_version = case
        when excluded.best_trust_level >= package_trust_state.best_trust_level then excluded.best_trust_version
        else package_trust_state.best_trust_version
    end,
    best_trust_observed_at = case
        when excluded.best_trust_level >= package_trust_state.best_trust_level then excluded.best_trust_observed_at
        else package_trust_state.best_trust_observed_at
    end,
    last_seen_version = excluded.last_seen_version,
    last_seen_at = excluded.last_seen_at`,
		ecosystem, name, level, version, observedAt,
	)
	return err
}

func (s *PostgresStore) Close() error {
	return s.db.Close()
}

// HealthCheck pings the underlying database. Satisfies
// server.HealthChecker so the readiness probe can report DB outages.
func (s *PostgresStore) HealthCheck(ctx context.Context) error {
	return s.db.PingContext(ctx)
}
