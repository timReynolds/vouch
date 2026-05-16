package otel

import (
	"context"
	"testing"

	"github.com/timreynolds/vouch/internal/config"
	"go.opentelemetry.io/otel"
)

// TestInitDisabledReturnsNoopShutdown confirms that calling Init with
// Enabled=false installs a no-op tracer and a no-op shutdown that can be
// invoked safely (multiple times) with no side effects.
func TestInitDisabledReturnsNoopShutdown(t *testing.T) {
	shutdown, err := Init(context.Background(), config.OTelConfig{Enabled: false})
	if err != nil {
		t.Fatalf("Init(disabled) returned error: %v", err)
	}
	if shutdown == nil {
		t.Fatal("Init(disabled) returned nil shutdown")
	}

	// otel.Tracer must always be usable, including before Init.
	tracer := otel.Tracer(TracerName)
	if tracer == nil {
		t.Fatal("otel.Tracer returned nil")
	}

	// Starting a span on the no-op provider must not panic, even though no
	// spans will actually be exported.
	_, span := tracer.Start(context.Background(), "test.span")
	span.End()

	// Shutdown is safe to call.
	if err := shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown returned error: %v", err)
	}
	// And safe to call twice.
	if err := shutdown(context.Background()); err != nil {
		t.Fatalf("repeat shutdown returned error: %v", err)
	}
}

// TestInitEnabledFallsBackOnUnreachableCollector verifies that even with
// tracing enabled, an unreachable collector does not block startup. The
// otlptracegrpc client uses a lazy connection, so Init succeeds and spans
// will silently fail to export — the critical contract is that Init returns
// without error and a usable shutdown.
func TestInitEnabledFallsBackOnUnreachableCollector(t *testing.T) {
	// Point at a port nothing is listening on. Because grpc.NewClient is
	// non-blocking, this should still succeed at Init time.
	shutdown, err := Init(context.Background(), config.OTelConfig{
		Enabled:      true,
		Endpoint:     "127.0.0.1:1",
		ServiceName:  "vouch-test",
		SamplerRatio: 1.0,
		Insecure:     true,
	})
	if err != nil {
		t.Fatalf("Init returned error for unreachable collector: %v", err)
	}
	if shutdown == nil {
		t.Fatal("Init returned nil shutdown")
	}
	t.Cleanup(func() { _ = shutdown(context.Background()) })
}

func TestSamplerFromRatio(t *testing.T) {
	tests := []struct {
		name  string
		ratio float64
		want  string
	}{
		{name: "always sample", ratio: 1.0, want: "AlwaysOnSampler"},
		{name: "never sample", ratio: 0.0, want: "AlwaysOffSampler"},
		{name: "negative is never", ratio: -0.5, want: "AlwaysOffSampler"},
		{name: "above one is always", ratio: 2.0, want: "AlwaysOnSampler"},
		{name: "ratio based", ratio: 0.25, want: "TraceIDRatioBased{0.25}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := samplerFromRatio(tt.ratio).Description()
			if got != tt.want {
				t.Fatalf("samplerFromRatio(%v).Description() = %q, want %q", tt.ratio, got, tt.want)
			}
		})
	}
}
