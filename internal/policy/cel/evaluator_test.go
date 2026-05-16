package cel

import (
	"context"
	"testing"
	"time"

	"github.com/timreynolds/vouch/internal/core"
)

func TestDefaultBundleCompiles(t *testing.T) {
	b, err := DefaultBundle()
	if err != nil {
		t.Fatalf("DefaultBundle: %v", err)
	}
	if _, err := New(b); err != nil {
		t.Fatalf("New(defaultBundle): %v", err)
	}
}

// activationFor wraps NewActivation with a fixture-friendly default
// cooldown configuration so tests don't repeat the map literal.
func activationFor(req core.PackageRequest, publishedAt *time.Time, now time.Time, required core.VerificationSpec, ver core.VerificationResult, cacheOutcome core.CacheOutcome, bestTrust int, cooldownDays int, allowUnknown bool, requireProvenance bool) map[string]any {
	return NewActivation(ActivationInput{
		Request:         req,
		PublishedAt:     publishedAt,
		Now:             now,
		Required:        required,
		Verification:    ver,
		CacheOutcome:    cacheOutcome,
		BestTrustLevel:  bestTrust,
		CooldownDays:    cooldownDays,
		AllowUnknownPub: allowUnknown,
		RequireProv:     requireProvenance,
		SupportsProv:    req.Ecosystem == "npm" || req.Ecosystem == "pypi",
	})
}

func defaultEvaluator(t *testing.T) *Evaluator {
	t.Helper()
	b, err := DefaultBundle()
	if err != nil {
		t.Fatalf("DefaultBundle: %v", err)
	}
	e, err := New(b)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return e
}

func TestDefaultBundlePreFetchMetadata(t *testing.T) {
	e := defaultEvaluator(t)
	act := activationFor(
		core.PackageRequest{Ecosystem: "npm", Name: "x", Kind: core.RequestKindMetadata},
		nil, time.Now(),
		core.VerificationSpec{}, core.VerificationResult{}, core.CacheOutcomeBypass, 0,
		7, false, false,
	)
	dec, err := e.Evaluate(context.Background(), PhasePreFetch, act)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if dec.Decision != core.PolicyAllow {
		t.Errorf("decision = %s, want allow (reason=%q)", dec.Decision, dec.Reason)
	}
}

func TestDefaultBundleCooldownActive(t *testing.T) {
	e := defaultEvaluator(t)
	now := time.Date(2026, 5, 14, 12, 0, 0, 0, time.UTC)
	publishedAt := now.Add(-2 * 24 * time.Hour)
	act := activationFor(
		core.PackageRequest{Ecosystem: "npm", Name: "x", Kind: core.RequestKindBlob},
		&publishedAt, now,
		core.VerificationSpec{}, core.VerificationResult{}, core.CacheOutcomeBypass, 0,
		7, false, false,
	)
	dec, err := e.Evaluate(context.Background(), PhasePreFetch, act)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if dec.Decision != core.PolicyDeny {
		t.Fatalf("decision = %s, want deny (reason=%q)", dec.Decision, dec.Reason)
	}
	if dec.TTL != 5*24*time.Hour {
		t.Errorf("TTL = %s, want %s", dec.TTL, 5*24*time.Hour)
	}
}

func TestDefaultBundleCooldownSatisfied(t *testing.T) {
	e := defaultEvaluator(t)
	now := time.Date(2026, 5, 14, 12, 0, 0, 0, time.UTC)
	publishedAt := now.Add(-8 * 24 * time.Hour)
	act := activationFor(
		core.PackageRequest{Ecosystem: "npm", Name: "x", Kind: core.RequestKindBlob},
		&publishedAt, now,
		core.VerificationSpec{}, core.VerificationResult{}, core.CacheOutcomeBypass, 0,
		7, false, true,
	)
	dec, err := e.Evaluate(context.Background(), PhasePreFetch, act)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if dec.Decision != core.PolicyAllow {
		t.Fatalf("decision = %s, want allow", dec.Decision)
	}
	if !dec.Required.RequireHash {
		t.Error("RequireHash should be true")
	}
	if !dec.Required.RequireProvenance {
		t.Error("RequireProvenance should be true when require_provenance && ecosystem supports provenance")
	}
}

func TestDefaultBundleUnknownPublishDenied(t *testing.T) {
	e := defaultEvaluator(t)
	act := activationFor(
		core.PackageRequest{Ecosystem: "npm", Name: "x", Kind: core.RequestKindBlob},
		nil, time.Now(),
		core.VerificationSpec{}, core.VerificationResult{}, core.CacheOutcomeBypass, 0,
		7, false, false,
	)
	dec, _ := e.Evaluate(context.Background(), PhasePreFetch, act)
	if dec.Decision != core.PolicyDeny {
		t.Errorf("decision = %s, want deny (reason=%q)", dec.Decision, dec.Reason)
	}
}

func TestDefaultBundlePostFetchTrustDowngrade(t *testing.T) {
	e := defaultEvaluator(t)
	act := activationFor(
		core.PackageRequest{Ecosystem: "npm", Name: "x", Kind: core.RequestKindBlob},
		nil, time.Now(),
		core.VerificationSpec{RequireHash: true},
		core.VerificationResult{Hash: core.VerificationOK},
		core.CacheOutcomeBypass, core.TrustLevelProvenance,
		7, false, false,
	)
	dec, _ := e.Evaluate(context.Background(), PhasePostFetch, act)
	if dec.Decision != core.PolicyDeny {
		t.Errorf("decision = %s, want deny", dec.Decision)
	}
}
