package ecosystem

import (
	"context"
	"net/http"
	"time"

	"github.com/timreynolds/vouch/internal/core"
)

type Adapter interface {
	Name() string
	ParseRequest(r *http.Request) (*core.PackageRequest, error)
	UpstreamPath(req core.PackageRequest) (string, error)
	MetadataRequest(req core.PackageRequest) (*core.PackageRequest, error)
	DistributionMetadata(metadataBody []byte, req core.PackageRequest) (DistributionMetadata, error)
	RewriteMetadata(artifact *core.Artifact, publicBaseURL string) error
	SerializeResponse(w http.ResponseWriter, r *http.Request, artifact *core.Artifact) error
	SerializeError(w http.ResponseWriter, req *core.PackageRequest, status int, reason string) error
}

// PublishTimeSource is an optional capability adapters can implement
// when their primary metadata format omits per-version publish times.
// Returns ok=false on lookup failure (network error, 404, parse error,
// version not in payload) — callers treat that the same as "unknown
// publish time" and fall through to the existing policy.
type PublishTimeSource interface {
	LookupPublishTime(ctx context.Context, name, version string) (t time.Time, ok bool, err error)
}

type DistributionMetadata struct {
	PublishedAt  *time.Time
	NativeDigest string
	Hash         HashExpectation
}

type HashExpectation struct {
	Integrity string
	Shasum    string
	SHA256    string
}
