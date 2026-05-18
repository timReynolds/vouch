package policy

import (
	"context"
	"testing"
	"time"

	"github.com/timreynolds/vouch/internal/core"
	celpkg "github.com/timreynolds/vouch/internal/policy/cel"
)

// newTestEngine builds an Engine wired to the default CEL bundle. All
// existing engine assertions exercise the bundle by going through this
// helper.
func newTestEngine(t *testing.T, cfg EngineConfig) *Engine {
	t.Helper()
	bundle, err := celpkg.DefaultBundle()
	if err != nil {
		t.Fatalf("DefaultBundle: %v", err)
	}
	evaluator, err := celpkg.New(bundle)
	if err != nil {
		t.Fatalf("celpkg.New: %v", err)
	}
	return NewEngine(cfg, evaluator)
}

func TestEngineAllowsMetadataAndOtherRequests(t *testing.T) {
	engine := newTestEngine(t, EngineConfig{CooldownDays: 7})

	for _, kind := range []core.RequestKind{core.RequestKindMetadata, core.RequestKindOther} {
		decision := engine.Evaluate(context.Background(), EvaluationInput{
			Phase:   PolicyPhasePreFetch,
			Request: core.PackageRequest{Kind: kind},
		})

		if decision.Decision != core.PolicyAllow {
			t.Fatalf("expected %s request to be allowed, got %s", kind, decision.Decision)
		}
		if decision.Required.RequireHash {
			t.Fatalf("expected %s request not to require hash verification", kind)
		}
		if decision.Reason != ReasonCooldownNotRequired {
			t.Fatalf("expected reason %q, got %q", ReasonCooldownNotRequired, decision.Reason)
		}
	}
}

func TestEngineAllowsMatureBlobWithHashVerification(t *testing.T) {
	now := time.Date(2026, 5, 14, 12, 0, 0, 0, time.UTC)
	publishedAt := now.Add(-8 * 24 * time.Hour)
	engine := newTestEngine(t, EngineConfig{CooldownDays: 7})

	decision := engine.Evaluate(context.Background(), EvaluationInput{
		Phase:       PolicyPhasePreFetch,
		Request:     core.PackageRequest{Kind: core.RequestKindBlob},
		PublishedAt: &publishedAt,
		Now:         now,
	})

	if decision.Decision != core.PolicyAllow {
		t.Fatalf("expected mature blob request to be allowed, got %s", decision.Decision)
	}
	if !decision.Required.RequireHash {
		t.Fatal("expected mature blob request to require hash verification")
	}
	if decision.Reason != ReasonCooldownSatisfied {
		t.Fatalf("expected reason %q, got %q", ReasonCooldownSatisfied, decision.Reason)
	}
}

func TestEngineAllowsMatureGoBlobWithoutRegistryHash(t *testing.T) {
	now := time.Date(2026, 5, 14, 12, 0, 0, 0, time.UTC)
	publishedAt := now.Add(-8 * 24 * time.Hour)
	engine := newTestEngine(t, EngineConfig{CooldownDays: 7})

	decision := engine.Evaluate(context.Background(), EvaluationInput{
		Phase:       PolicyPhasePreFetch,
		Request:     core.PackageRequest{Ecosystem: "go", Kind: core.RequestKindBlob},
		PublishedAt: &publishedAt,
		Now:         now,
	})

	if decision.Decision != core.PolicyAllow {
		t.Fatalf("expected mature Go blob request to be allowed, got %s", decision.Decision)
	}
	if decision.Required.RequireHash {
		t.Fatal("expected Go module proxy blob request not to require registry hash verification")
	}
	if decision.Reason != ReasonCooldownSatisfied {
		t.Fatalf("expected reason %q, got %q", ReasonCooldownSatisfied, decision.Reason)
	}
}

func TestEngineRequiresProvenanceForNPMBlobWhenCapabilityEnabled(t *testing.T) {
	now := time.Date(2026, 5, 14, 12, 0, 0, 0, time.UTC)
	publishedAt := now.Add(-8 * 24 * time.Hour)
	engine := newTestEngine(t, EngineConfig{
		CooldownDays: 7,
		Capabilities: CapabilityFlags{
			RequireProvenance:    true,
			ProvenanceEcosystems: map[string]bool{"npm": true},
		},
	})

	decision := engine.Evaluate(context.Background(), EvaluationInput{
		Phase:       PolicyPhasePreFetch,
		Request:     core.PackageRequest{Ecosystem: "npm", Kind: core.RequestKindBlob},
		PublishedAt: &publishedAt,
		Now:         now,
	})

	if decision.Decision != core.PolicyAllow {
		t.Fatalf("expected npm blob request to be allowed, got %s", decision.Decision)
	}
	if !decision.Required.RequireHash {
		t.Fatal("expected npm blob request to require hash verification")
	}
	if !decision.Required.RequireProvenance {
		t.Fatal("expected npm blob request to require provenance verification")
	}
}

func TestEngineRequiresProvenanceForPyPIBlobWhenCapabilityEnabled(t *testing.T) {
	now := time.Date(2026, 5, 14, 12, 0, 0, 0, time.UTC)
	publishedAt := now.Add(-8 * 24 * time.Hour)
	engine := newTestEngine(t, EngineConfig{
		CooldownDays: 7,
		Capabilities: CapabilityFlags{
			RequireProvenance:    true,
			ProvenanceEcosystems: map[string]bool{"pypi": true},
		},
	})

	decision := engine.Evaluate(context.Background(), EvaluationInput{
		Phase:       PolicyPhasePreFetch,
		Request:     core.PackageRequest{Ecosystem: "pypi", Kind: core.RequestKindBlob},
		PublishedAt: &publishedAt,
		Now:         now,
	})

	if decision.Decision != core.PolicyAllow {
		t.Fatalf("expected PyPI blob request to be allowed, got %s", decision.Decision)
	}
	if !decision.Required.RequireHash {
		t.Fatal("expected PyPI blob request to require hash verification")
	}
	if !decision.Required.RequireProvenance {
		t.Fatal("expected PyPI blob request to require provenance verification")
	}
}

func TestEngineHandlesUnknownPublishTime(t *testing.T) {
	for _, tt := range []struct {
		name      string
		config    EngineConfig
		want      core.PolicyDecisionKind
		wantHash  bool
		wantCause string
	}{
		{
			name:      "denied by default",
			config:    EngineConfig{CooldownDays: 7},
			want:      core.PolicyDeny,
			wantCause: ReasonPublishTimeUnknown,
		},
		{
			name:      "allowed when configured",
			config:    EngineConfig{CooldownDays: 7, AllowUnknownPublishTime: true},
			want:      core.PolicyAllow,
			wantHash:  true,
			wantCause: ReasonPublishTimeUnknownAllow,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			engine := newTestEngine(t, tt.config)

			decision := engine.Evaluate(context.Background(), EvaluationInput{
				Phase:   PolicyPhasePreFetch,
				Request: core.PackageRequest{Kind: core.RequestKindBlob},
			})

			if decision.Decision != tt.want {
				t.Fatalf("expected decision %s, got %s", tt.want, decision.Decision)
			}
			if decision.Required.RequireHash != tt.wantHash {
				t.Fatalf("expected RequireHash=%t, got %t", tt.wantHash, decision.Required.RequireHash)
			}
			if decision.Reason != tt.wantCause {
				t.Fatalf("expected reason %q, got %q", tt.wantCause, decision.Reason)
			}
		})
	}
}

func TestEngineDeniesTooNewBlob(t *testing.T) {
	now := time.Date(2026, 5, 14, 12, 0, 0, 0, time.UTC)
	publishedAt := now.Add(-2 * 24 * time.Hour)
	engine := newTestEngine(t, EngineConfig{CooldownDays: 7})

	decision := engine.Evaluate(context.Background(), EvaluationInput{
		Phase:       PolicyPhasePreFetch,
		Request:     core.PackageRequest{Kind: core.RequestKindBlob},
		PublishedAt: &publishedAt,
		Now:         now,
	})

	if decision.Decision != core.PolicyDeny {
		t.Fatalf("expected too-new blob request to be denied, got %s", decision.Decision)
	}
	if decision.Reason != ReasonCooldownActive {
		t.Fatalf("expected reason %q, got %q", ReasonCooldownActive, decision.Reason)
	}
	if decision.TTL != 5*24*time.Hour {
		t.Fatalf("expected TTL %s, got %s", 5*24*time.Hour, decision.TTL)
	}
}

func TestEnginePostFetchDeniesFailedRequiredHash(t *testing.T) {
	engine := newTestEngine(t, EngineConfig{CooldownDays: 7})

	decision := engine.Evaluate(context.Background(), EvaluationInput{
		Phase:    PolicyPhasePostFetch,
		Request:  core.PackageRequest{Kind: core.RequestKindBlob},
		Required: core.VerificationSpec{RequireHash: true},
		Verification: core.VerificationResult{
			Hash:          core.VerificationInvalid,
			FailureReason: "sha512 integrity mismatch",
		},
	})

	if decision.Decision != core.PolicyDeny {
		t.Fatalf("expected post-fetch hash failure to be denied, got %s", decision.Decision)
	}
	if decision.Reason != "sha512 integrity mismatch" {
		t.Fatalf("expected verification failure reason, got %q", decision.Reason)
	}
}

func TestEnginePostFetchAllowsVerifiedRequiredHash(t *testing.T) {
	engine := newTestEngine(t, EngineConfig{CooldownDays: 7})

	decision := engine.Evaluate(context.Background(), EvaluationInput{
		Phase:    PolicyPhasePostFetch,
		Request:  core.PackageRequest{Kind: core.RequestKindBlob},
		Required: core.VerificationSpec{RequireHash: true},
		Verification: core.VerificationResult{
			Hash: core.VerificationOK,
		},
	})

	if decision.Decision != core.PolicyAllow {
		t.Fatalf("expected verified hash to be allowed, got %s", decision.Decision)
	}
	if decision.Reason != ReasonVerificationSatisfied {
		t.Fatalf("expected reason %q, got %q", ReasonVerificationSatisfied, decision.Reason)
	}
}

func TestEnginePostFetchDeniesTrustDowngrade(t *testing.T) {
	engine := newTestEngine(t, EngineConfig{CooldownDays: 7})

	decision := engine.Evaluate(context.Background(), EvaluationInput{
		Phase:    PolicyPhasePostFetch,
		Request:  core.PackageRequest{Ecosystem: "npm", Kind: core.RequestKindBlob, Name: "lodash", Version: "4.17.21"},
		Required: core.VerificationSpec{RequireHash: true},
		Verification: core.VerificationResult{
			Hash: core.VerificationOK,
		},
		BestTrustLevel: core.TrustLevelProvenance,
	})

	if decision.Decision != core.PolicyDeny {
		t.Fatalf("expected trust downgrade to be denied, got %s", decision.Decision)
	}
	if decision.Reason != ReasonTrustDowngrade {
		t.Fatalf("expected reason %q, got %q", ReasonTrustDowngrade, decision.Reason)
	}
}

func TestEnginePostFetchAllowsAtSameTrustLevel(t *testing.T) {
	engine := newTestEngine(t, EngineConfig{CooldownDays: 7})

	decision := engine.Evaluate(context.Background(), EvaluationInput{
		Phase:    PolicyPhasePostFetch,
		Request:  core.PackageRequest{Ecosystem: "npm", Kind: core.RequestKindBlob},
		Required: core.VerificationSpec{RequireHash: true, RequireProvenance: true},
		Verification: core.VerificationResult{
			Hash:       core.VerificationOK,
			Provenance: core.VerificationOK,
		},
		BestTrustLevel: core.TrustLevelProvenance,
	})

	if decision.Decision != core.PolicyAllow {
		t.Fatalf("expected matching trust level to be allowed, got %s reason=%q", decision.Decision, decision.Reason)
	}
}

func TestEnginePostFetchIgnoresTrustForMetadata(t *testing.T) {
	engine := newTestEngine(t, EngineConfig{CooldownDays: 7})

	decision := engine.Evaluate(context.Background(), EvaluationInput{
		Phase:          PolicyPhasePostFetch,
		Request:        core.PackageRequest{Ecosystem: "npm", Kind: core.RequestKindMetadata},
		BestTrustLevel: core.TrustLevelProvenance,
	})

	if decision.Decision != core.PolicyAllow {
		t.Fatalf("expected metadata to skip trust check, got %s reason=%q", decision.Decision, decision.Reason)
	}
}

func TestEnginePostFetchDeniesFailedRequiredProvenance(t *testing.T) {
	engine := newTestEngine(t, EngineConfig{CooldownDays: 7})

	decision := engine.Evaluate(context.Background(), EvaluationInput{
		Phase:    PolicyPhasePostFetch,
		Request:  core.PackageRequest{Ecosystem: "npm", Kind: core.RequestKindBlob},
		Required: core.VerificationSpec{RequireHash: true, RequireProvenance: true},
		Verification: core.VerificationResult{
			Hash:          core.VerificationOK,
			Provenance:    core.VerificationMissing,
			FailureReason: "npm registry did not provide provenance attestations",
		},
	})

	if decision.Decision != core.PolicyDeny {
		t.Fatalf("expected post-fetch provenance failure to be denied, got %s", decision.Decision)
	}
	if decision.Reason != "npm registry did not provide provenance attestations" {
		t.Fatalf("expected provenance failure reason, got %q", decision.Reason)
	}
}
