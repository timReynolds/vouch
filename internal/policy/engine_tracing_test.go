package policy

import (
	"context"
	"testing"

	"github.com/timreynolds/vouch/internal/core"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// TestEngineEmitsPolicyEvaluateSpan asserts that Engine.Evaluate produces a
// span named "policy.evaluate" with the decision/reason attributes.
func TestEngineEmitsPolicyEvaluateSpan(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })

	previous := otel.GetTracerProvider()
	otel.SetTracerProvider(provider)
	t.Cleanup(func() { otel.SetTracerProvider(previous) })

	engine := newTestEngine(t, EngineConfig{CooldownDays: 7})
	engine.Evaluate(context.Background(), EvaluationInput{
		Phase:   PolicyPhasePreFetch,
		Request: core.PackageRequest{Kind: core.RequestKindMetadata},
	})

	spans := exporter.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("expected 1 span, got %d", len(spans))
	}
	span := spans[0]
	if span.Name != "policy.evaluate" {
		t.Fatalf("expected span name policy.evaluate, got %q", span.Name)
	}

	attrs := map[string]string{}
	for _, kv := range span.Attributes {
		attrs[string(kv.Key)] = kv.Value.AsString()
	}
	if attrs["decision"] != string(core.PolicyAllow) {
		t.Fatalf("expected decision=%s attribute, got %q", core.PolicyAllow, attrs["decision"])
	}
	if attrs["reason"] != ReasonCooldownNotRequired {
		t.Fatalf("expected reason=%s attribute, got %q", ReasonCooldownNotRequired, attrs["reason"])
	}
}
