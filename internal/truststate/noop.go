package truststate

import (
	"context"
	"time"
)

// NoopStore disables trust-state tracking. Get always reports Found=false and
// Upsert is a no-op. This is the default when the operator has not opted in.
type NoopStore struct{}

func NewNoopStore() *NoopStore {
	return &NoopStore{}
}

func (*NoopStore) Get(context.Context, string, string) (Snapshot, error) {
	return Snapshot{}, nil
}

func (*NoopStore) Upsert(context.Context, string, string, string, int, time.Time) error {
	return nil
}

func (*NoopStore) Close() error { return nil }
