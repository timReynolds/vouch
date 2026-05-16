package cel

import (
	"context"
	"errors"
	"fmt"
	"time"

	celgo "github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types/ref"
	"github.com/timreynolds/vouch/internal/core"
)

// Phase names match the YAML keys. They are the single source of truth;
// the policy package aliases them.
type Phase string

const (
	PhasePreFetch  Phase = "pre_fetch"
	PhasePostFetch Phase = "post_fetch"
)

// Capability names appear as keys under a rule's `required:` map and on
// fields of core.VerificationSpec.
const (
	CapabilityHash       = "hash"
	CapabilityProvenance = "provenance"
)

// ReasonPolicyBundleError surfaces a CEL evaluation failure (e.g., null
// dereference at runtime) so audit and metrics can distinguish bundle bugs
// from intentional denies.
const ReasonPolicyBundleError = "policy_bundle_error"

// ReasonPolicyNoMatch is the fail-closed default when no rule in a phase
// matches the request.
const ReasonPolicyNoMatch = "policy_no_match"

// Evaluator holds the compiled programs for a single bundle. It is safe
// for concurrent use after construction.
type Evaluator struct {
	preFetch  []compiledRule
	postFetch []compiledRule
}

type compiledRule struct {
	id       string
	decision core.PolicyDecisionKind
	when     celgo.Program
	reason   celgo.Program
	ttl      celgo.Program
	required map[string]celgo.Program
}

// New compiles every CEL expression in the bundle. Compilation errors
// surface at startup so misconfigured bundles can never reach the request
// path.
func New(b *Bundle) (*Evaluator, error) {
	if b == nil {
		return nil, errors.New("nil bundle")
	}
	celEnv, err := env()
	if err != nil {
		return nil, fmt.Errorf("build cel env: %w", err)
	}
	pre, err := compileRules(celEnv, PhasePreFetch, b.PreFetch)
	if err != nil {
		return nil, err
	}
	post, err := compileRules(celEnv, PhasePostFetch, b.PostFetch)
	if err != nil {
		return nil, err
	}
	return &Evaluator{preFetch: pre, postFetch: post}, nil
}

func compileRules(celEnv *celgo.Env, phase Phase, rules []Rule) ([]compiledRule, error) {
	compiled := make([]compiledRule, 0, len(rules))
	for i, r := range rules {
		kind, err := parseDecision(r.Decision)
		if err != nil {
			return nil, fmt.Errorf("%s rule %d (%s): %w", phase, i, r.ID, err)
		}
		when, err := compileExpr(celEnv, r.When, celgo.BoolType)
		if err != nil {
			return nil, fmt.Errorf("%s rule %d (%s) when: %w", phase, i, r.ID, err)
		}
		reason, err := compileExpr(celEnv, r.Reason, celgo.StringType)
		if err != nil {
			return nil, fmt.Errorf("%s rule %d (%s) reason: %w", phase, i, r.ID, err)
		}
		var ttl celgo.Program
		if r.TTL != "" {
			ttl, err = compileExpr(celEnv, r.TTL, celgo.DurationType)
			if err != nil {
				return nil, fmt.Errorf("%s rule %d (%s) ttl: %w", phase, i, r.ID, err)
			}
		}
		var required map[string]celgo.Program
		if len(r.Required) > 0 {
			required = make(map[string]celgo.Program, len(r.Required))
			for cap, expr := range r.Required {
				if err := validateCapability(cap); err != nil {
					return nil, fmt.Errorf("%s rule %d (%s) required.%s: %w", phase, i, r.ID, cap, err)
				}
				p, err := compileExpr(celEnv, expr, celgo.BoolType)
				if err != nil {
					return nil, fmt.Errorf("%s rule %d (%s) required.%s: %w", phase, i, r.ID, cap, err)
				}
				required[cap] = p
			}
		}
		compiled = append(compiled, compiledRule{
			id:       r.ID,
			decision: kind,
			when:     when,
			reason:   reason,
			ttl:      ttl,
			required: required,
		})
	}
	return compiled, nil
}

func compileExpr(celEnv *celgo.Env, src string, want *celgo.Type) (celgo.Program, error) {
	if src == "" {
		return nil, errors.New("empty expression")
	}
	ast, issues := celEnv.Compile(src)
	if issues != nil && issues.Err() != nil {
		return nil, issues.Err()
	}
	if want != nil && !ast.OutputType().IsAssignableType(want) {
		return nil, fmt.Errorf("expression %q has type %s, want %s", src, ast.OutputType(), want)
	}
	return celEnv.Program(ast)
}

func parseDecision(s string) (core.PolicyDecisionKind, error) {
	kind := core.PolicyDecisionKind(s)
	switch kind {
	case core.PolicyAllow, core.PolicyDeny, core.PolicyAllowWithWarning:
		return kind, nil
	default:
		return "", fmt.Errorf("unknown decision %q (want %s|%s|%s)",
			s, core.PolicyAllow, core.PolicyDeny, core.PolicyAllowWithWarning)
	}
}

// Evaluate walks the rules for the given phase against the activation. The
// first rule whose `when` is true produces the decision. When no rule
// matches the result is a fail-closed deny with ReasonPolicyNoMatch.
//
// The activation key set must match the schema declared in env(); missing
// keys cause CEL runtime errors.
func (e *Evaluator) Evaluate(ctx context.Context, phase Phase, activation map[string]any) (core.PolicyDecision, error) {
	rules := e.rulesFor(phase)
	if rules == nil {
		return core.PolicyDecision{Decision: core.PolicyDeny, Reason: ReasonPolicyNoMatch}, nil
	}
	for _, r := range rules {
		matched, err := evalBool(ctx, r.when, activation)
		if err != nil {
			return bundleError(r.id, "when", err), nil
		}
		if !matched {
			continue
		}
		reason, err := evalString(ctx, r.reason, activation)
		if err != nil {
			return bundleError(r.id, "reason", err), nil
		}
		decision := core.PolicyDecision{Decision: r.decision, Reason: reason}
		if r.ttl != nil {
			d, err := evalDuration(ctx, r.ttl, activation)
			if err != nil {
				return bundleError(r.id, "ttl", err), nil
			}
			decision.TTL = d
		}
		if r.required != nil {
			required, err := evalRequired(ctx, r.required, activation)
			if err != nil {
				return bundleError(r.id, "required", err), nil
			}
			decision.Required = required
		}
		return decision, nil
	}
	return core.PolicyDecision{Decision: core.PolicyDeny, Reason: ReasonPolicyNoMatch}, nil
}

func (e *Evaluator) rulesFor(phase Phase) []compiledRule {
	switch phase {
	case PhasePreFetch:
		return e.preFetch
	case PhasePostFetch:
		return e.postFetch
	default:
		return nil
	}
}

func evalBool(ctx context.Context, p celgo.Program, act map[string]any) (bool, error) {
	out, _, err := p.ContextEval(ctx, act)
	if err != nil {
		return false, err
	}
	b, ok := out.Value().(bool)
	if !ok {
		return false, fmt.Errorf("expected bool, got %T", out.Value())
	}
	return b, nil
}

func evalString(ctx context.Context, p celgo.Program, act map[string]any) (string, error) {
	out, _, err := p.ContextEval(ctx, act)
	if err != nil {
		return "", err
	}
	s, ok := out.Value().(string)
	if !ok {
		return "", fmt.Errorf("expected string, got %T", out.Value())
	}
	return s, nil
}

func evalDuration(ctx context.Context, p celgo.Program, act map[string]any) (time.Duration, error) {
	out, _, err := p.ContextEval(ctx, act)
	if err != nil {
		return 0, err
	}
	switch v := out.Value().(type) {
	case time.Duration:
		return v, nil
	case ref.Val:
		if d, ok := v.Value().(time.Duration); ok {
			return d, nil
		}
	}
	return 0, fmt.Errorf("expected duration, got %T", out.Value())
}

func evalRequired(ctx context.Context, programs map[string]celgo.Program, act map[string]any) (core.VerificationSpec, error) {
	var spec core.VerificationSpec
	for capability, p := range programs {
		b, err := evalBool(ctx, p, act)
		if err != nil {
			return spec, fmt.Errorf("%s: %w", capability, err)
		}
		switch capability {
		case CapabilityHash:
			spec.RequireHash = b
		case CapabilityProvenance:
			spec.RequireProvenance = b
		default:
			return spec, validateCapability(capability)
		}
	}
	return spec, nil
}

func validateCapability(capability string) error {
	switch capability {
	case CapabilityHash, CapabilityProvenance:
		return nil
	default:
		return fmt.Errorf("unknown capability %q", capability)
	}
}

func bundleError(ruleID, field string, err error) core.PolicyDecision {
	return core.PolicyDecision{
		Decision: core.PolicyDeny,
		Reason:   fmt.Sprintf("%s: rule %q %s: %s", ReasonPolicyBundleError, ruleID, field, err.Error()),
	}
}
