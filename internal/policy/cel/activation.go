package cel

import (
	"time"

	"github.com/timreynolds/vouch/internal/core"
)

// ActivationInput collects everything the engine knows at evaluation time.
// Building a *core.PolicyDecision is the responsibility of the evaluator.
type ActivationInput struct {
	Request         core.PackageRequest
	PublishedAt     *time.Time
	Now             time.Time
	Required        core.VerificationSpec
	Verification    core.VerificationResult
	CacheOutcome    core.CacheOutcome
	BestTrustLevel  int
	CooldownDays    int
	AllowUnknownPub bool
	RequireProv     bool
	SupportsProv    bool
}

// NewActivation produces the variable bag that a compiled bundle expects.
// The cel package owns this layout so the schema (env() in schema.go) and
// the activation cannot drift.
func NewActivation(in ActivationInput) map[string]any {
	hasPublishedAt := in.PublishedAt != nil
	pubAt := time.Time{}
	if hasPublishedAt {
		pubAt = *in.PublishedAt
	}
	return map[string]any{
		varRequest: map[string]string{
			"ecosystem": in.Request.Ecosystem,
			"name":      in.Request.Name,
			"version":   in.Request.Version,
			"kind":      string(in.Request.Kind),
		},
		varHasPublishedAt: hasPublishedAt,
		varPublishedAt:    pubAt,
		varNow:            in.Now,
		varRequired: map[string]bool{
			CapabilityHash:       in.Required.RequireHash,
			CapabilityProvenance: in.Required.RequireProvenance,
		},
		varVerification: map[string]any{
			"hash":            string(in.Verification.Hash),
			"provenance":      string(in.Verification.Provenance),
			"trust_level":     in.Verification.TrustLevel(),
			"signer_identity": in.Verification.SignerIdentity,
			"subject_digest":  in.Verification.SubjectDigest,
			"failure_reason":  in.Verification.FailureReason,
		},
		varCacheOutcome:   string(in.CacheOutcome),
		varBestTrustLevel: in.BestTrustLevel,
		varSupportsProv:   in.SupportsProv,
		varConfig: map[string]any{
			"cooldown_days":              in.CooldownDays,
			"allow_unknown_publish_time": in.AllowUnknownPub,
			"require_provenance":         in.RequireProv,
		},
	}
}
