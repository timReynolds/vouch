package audit

import (
	"context"
	"time"

	"github.com/timreynolds/vouch/internal/core"
)

type Entry struct {
	ID             string                  `json:"id"`
	ServedAt       time.Time               `json:"served_at"`
	ClientIdentity string                  `json:"client_identity"`
	Method         string                  `json:"method,omitempty"`
	Ecosystem      string                  `json:"ecosystem"`
	Package        string                  `json:"package"`
	Version        string                  `json:"version"`
	RequestKind    core.RequestKind        `json:"request_kind"`
	ArtifactSHA256 string                  `json:"artifact_sha256,omitempty"`
	NativeDigest   string                  `json:"native_digest,omitempty"`
	PolicyDecision core.PolicyDecisionKind `json:"policy_decision"`
	PolicyReason   string                  `json:"policy_reason"`
	Verification   core.VerificationResult `json:"verification"`
	CacheOutcome   core.CacheOutcome       `json:"cache_outcome"`
	UpstreamMS     int64                   `json:"upstream_ms"`
	StatusCode     int                     `json:"status_code"`
	TraceID        string                  `json:"trace_id,omitempty"`
}

type Recorder interface {
	Record(ctx context.Context, entry Entry) error
	Close() error
}

type NoopRecorder struct{}

func NewNoopRecorder() *NoopRecorder {
	return &NoopRecorder{}
}

func (r *NoopRecorder) Record(context.Context, Entry) error {
	return nil
}

func (r *NoopRecorder) Close() error {
	return nil
}
