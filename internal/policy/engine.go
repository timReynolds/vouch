package policy

import (
	"context"
	"time"

	"github.com/timreynolds/vouch/internal/core"
	otelpkg "github.com/timreynolds/vouch/internal/otel"
	celpkg "github.com/timreynolds/vouch/internal/policy/cel"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
)

// Reason constants. Must stay in sync with the strings produced by the
// default bundle in internal/policy/cel/default_bundle.yaml — the
// equivalence test in policy/cel pins the contract.
const (
	ReasonCooldownNotRequired     = "cooldown not required for request kind"
	ReasonPublishTimeUnknown      = "publish time unknown"
	ReasonPublishTimeUnknownAllow = "publish time unknown but allowed by policy"
	ReasonCooldownActive          = "package age is below cooldown"
	ReasonCooldownSatisfied       = "package age satisfies cooldown"
	ReasonVerificationNotRequired = "verification not required by policy"
	ReasonVerificationSatisfied   = "verification satisfies policy"
	ReasonHashVerificationFailed  = "hash verification failed"
	ReasonProvenanceFailed        = "provenance verification failed"
	ReasonTrustDowngrade          = "trust_downgrade"
)

// EngineConfig holds the static policy knobs exposed to CEL bundles under
// the `config.*` variable. Bundles author against these names.
type EngineConfig struct {
	CooldownDays            int
	AllowUnknownPublishTime bool
	Capabilities            CapabilityFlags
}

type CapabilityFlags struct {
	RequireProvenance    bool
	ProvenanceEcosystems map[string]bool
}

// PolicyPhase aliases celpkg.Phase so the engine and bundle agree on a
// single set of phase identifiers ("pre_fetch", "post_fetch").
type PolicyPhase = celpkg.Phase

const (
	PolicyPhasePreFetch  = celpkg.PhasePreFetch
	PolicyPhasePostFetch = celpkg.PhasePostFetch
)

// Engine wraps a compiled CEL evaluator with the static config that
// bundles read from `config.*`. The engine is stateless beyond its clock
// and the compiled programs.
type Engine struct {
	config    EngineConfig
	evaluator *celpkg.Evaluator
	clock     func() time.Time
}

func NewEngine(config EngineConfig, evaluator *celpkg.Evaluator) *Engine {
	return &Engine{
		config:    config,
		evaluator: evaluator,
		clock:     time.Now,
	}
}

func (e *Engine) Evaluate(ctx context.Context, input EvaluationInput) core.PolicyDecision {
	ctx, span := otel.Tracer(otelpkg.TracerName).Start(ctx, "policy.evaluate")
	defer span.End()
	span.SetAttributes(
		attribute.String("vouch.policy.phase", string(input.Phase)),
		attribute.String("vouch.ecosystem", input.Request.Ecosystem),
		attribute.String("vouch.package", input.Request.Name),
		attribute.String("vouch.version", input.Request.Version),
	)

	now := input.Now
	if now.IsZero() {
		now = e.clock()
	}

	decision, err := e.evaluator.Evaluate(ctx, input.Phase, e.activation(input, now))
	if err != nil {
		span.RecordError(err)
		decision = core.PolicyDecision{Decision: core.PolicyDeny, Reason: celpkg.ReasonPolicyBundleError}
	}

	span.SetAttributes(
		attribute.String("decision", string(decision.Decision)),
		attribute.String("reason", decision.Reason),
	)
	return decision
}

// EvaluateVersion runs the pre-fetch rules for a single package version
// without requiring blob bytes. It is intended for metadata-time decisions
// such as hiding policy-denied versions from a packument response.
// publishedAt may be the zero value when the registry did not include a
// timestamp for the version.
func (e *Engine) EvaluateVersion(ctx context.Context, ecosystem, name, version string, publishedAt time.Time) core.PolicyDecision {
	input := EvaluationInput{
		Phase: PolicyPhasePreFetch,
		Request: core.PackageRequest{
			Ecosystem: ecosystem,
			Name:      name,
			Version:   version,
			Kind:      core.RequestKindBlob,
		},
	}
	if !publishedAt.IsZero() {
		input.PublishedAt = &publishedAt
	}
	return e.Evaluate(ctx, input)
}

func (e *Engine) activation(input EvaluationInput, now time.Time) map[string]any {
	return celpkg.NewActivation(celpkg.ActivationInput{
		Request:         input.Request,
		PublishedAt:     input.PublishedAt,
		Now:             now,
		Required:        input.Required,
		Verification:    input.Verification,
		CacheOutcome:    input.CacheOutcome,
		BestTrustLevel:  input.BestTrustLevel,
		CooldownDays:    e.config.CooldownDays,
		AllowUnknownPub: e.config.AllowUnknownPublishTime,
		RequireProv:     e.config.Capabilities.RequireProvenance,
		SupportsProv:    e.config.Capabilities.ProvenanceEcosystems[input.Request.Ecosystem],
	})
}
