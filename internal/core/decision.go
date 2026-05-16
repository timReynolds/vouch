package core

import "time"

type VerificationSpec struct {
	RequireHash       bool
	RequireProvenance bool
}

type VerificationStatus string

const (
	VerificationOK          VerificationStatus = "ok"
	VerificationMissing     VerificationStatus = "missing"
	VerificationInvalid     VerificationStatus = "invalid"
	VerificationUnsupported VerificationStatus = "unsupported"
	VerificationNotRequired VerificationStatus = "not_required"
)

type VerificationResult struct {
	Hash            VerificationStatus `json:"hash"`
	Provenance      VerificationStatus `json:"provenance"`
	TrustDowngraded bool               `json:"trust_downgraded"`
	SignerIdentity  string             `json:"signer_identity,omitempty"`
	SubjectDigest   string             `json:"subject_digest,omitempty"`
	FailureReason   string             `json:"failure_reason,omitempty"`
}

// Ordered trust levels used to compare verification outcomes across requests
// for the same package. Higher is stronger; only an `ok` status counts toward
// the level for its dimension.
const (
	TrustLevelNone       = 0
	TrustLevelHash       = 1
	TrustLevelProvenance = 2
)

// TrustLevel returns the highest trust dimension the result actually verified.
// A `not_required`, `missing`, `invalid`, or `unsupported` status does not
// contribute — only `ok`.
func (r VerificationResult) TrustLevel() int {
	switch {
	case r.Provenance == VerificationOK:
		return TrustLevelProvenance
	case r.Hash == VerificationOK:
		return TrustLevelHash
	default:
		return TrustLevelNone
	}
}

type PolicyDecisionKind string

const (
	PolicyAllow            PolicyDecisionKind = "allow"
	PolicyDeny             PolicyDecisionKind = "deny"
	PolicyAllowWithWarning PolicyDecisionKind = "allow_with_warning"
)

type PolicyDecision struct {
	Decision PolicyDecisionKind
	Reason   string
	Required VerificationSpec
	TTL      time.Duration
}
