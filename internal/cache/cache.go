package cache

import (
	"context"
	"time"

	"github.com/timreynolds/vouch/internal/core"
)

const DefaultMetadataTTL = 5 * time.Minute

type Store interface {
	GetMetadata(ctx context.Context, req core.PackageRequest, now time.Time) (*core.Artifact, bool, error)
	PutMetadata(ctx context.Context, artifact *core.Artifact, ttl time.Duration, now time.Time) error
	GetBlob(ctx context.Context, req core.PackageRequest, expectedNativeDigest string) (*core.Artifact, bool, error)
	PutBlob(ctx context.Context, artifact *core.Artifact) error
}
