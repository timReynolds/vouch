package policy

import (
	"time"

	"github.com/timreynolds/vouch/internal/core"
)

// EvaluationInput contains request context and known package metadata for policy evaluation.
type EvaluationInput struct {
	Phase PolicyPhase

	Request core.PackageRequest

	// PublishedAt is nil when publish time is unavailable from registry metadata.
	PublishedAt *time.Time

	// Required carries verification requirements established by pre-fetch policy into post-fetch policy.
	Required core.VerificationSpec

	// Verification is populated during post-fetch policy evaluation.
	Verification core.VerificationResult

	// CacheOutcome is populated during post-fetch policy evaluation.
	CacheOutcome core.CacheOutcome

	// BestTrustLevel is the highest trust level previously observed for this
	// package. Post-fetch evaluation denies the request when the current
	// verification falls below it. Zero disables the check.
	BestTrustLevel int

	// Now is optional. When zero, Engine uses its clock.
	Now time.Time
}
