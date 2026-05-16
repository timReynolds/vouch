// Package truststate persists the best verification trust level that Vouch
// has ever served for a given package. The proxy reads the stored level
// before responding so that a request yielding a lower level can be denied
// with reason "trust_downgrade".
package truststate

import (
	"context"
	"time"
)

// Snapshot reports the best trust level previously observed for a package.
// Found is false when nothing has been recorded yet, in which case the other
// fields are zero values.
type Snapshot struct {
	Level      int
	Version    string
	ObservedAt time.Time
	Found      bool
}

// Store reads and writes the per-package best trust level. Implementations
// must be safe for concurrent use.
type Store interface {
	Get(ctx context.Context, ecosystem, name string) (Snapshot, error)
	Upsert(ctx context.Context, ecosystem, name, version string, level int, observedAt time.Time) error
	Close() error
}
