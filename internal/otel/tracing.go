// Package otel wires OpenTelemetry tracing for vouch.
//
// Init returns a shutdown func that flushes spans. When tracing is disabled
// (or the OTLP exporter cannot be reached at startup) Init installs a no-op
// TracerProvider so otel.Tracer("vouch") is always safe to use.
package otel

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/timreynolds/vouch/internal/config"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
	"go.opentelemetry.io/otel/trace/noop"
)

// TracerName is the well-known name used throughout the codebase for
// otel.Tracer(...).
const TracerName = "vouch"

// ShutdownFunc flushes any buffered spans and releases tracing resources.
// It is always safe to call (including when tracing was never enabled).
type ShutdownFunc func(context.Context) error

// Init initialises the global OpenTelemetry tracer. When cfg.Enabled is false
// it installs a no-op provider and returns a no-op shutdown.
//
// Exporter failure to connect MUST NOT block startup: if the OTLP exporter
// cannot be created the function logs a warning, installs a no-op provider,
// and returns a no-op shutdown.
func Init(ctx context.Context, cfg config.OTelConfig) (ShutdownFunc, error) {
	if !cfg.Enabled {
		installNoop()
		return noopShutdown, nil
	}

	exporter, err := newExporter(ctx, cfg)
	if err != nil {
		slog.Warn("otel: exporter unavailable, tracing disabled",
			"error", err,
			"endpoint", cfg.Endpoint,
		)
		installNoop()
		return noopShutdown, nil
	}

	res, err := resource.New(ctx,
		resource.WithAttributes(semconv.ServiceName(cfg.ServiceName)),
	)
	if err != nil {
		// Fall back to a resource that still names the service.
		res = resource.NewSchemaless(semconv.ServiceName(cfg.ServiceName))
	}

	provider := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exporter),
		sdktrace.WithSampler(samplerFromRatio(cfg.SamplerRatio)),
		sdktrace.WithResource(res),
	)
	otel.SetTracerProvider(provider)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	slog.Info("otel: tracing enabled",
		"endpoint", cfg.Endpoint,
		"service_name", cfg.ServiceName,
		"sampler_ratio", cfg.SamplerRatio,
	)

	return func(shutdownCtx context.Context) error {
		if err := provider.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("otel: shutdown provider: %w", err)
		}
		return nil
	}, nil
}

func newExporter(ctx context.Context, cfg config.OTelConfig) (*otlptrace.Exporter, error) {
	opts := []otlptracegrpc.Option{
		otlptracegrpc.WithEndpoint(cfg.Endpoint),
	}
	if cfg.Insecure {
		opts = append(opts, otlptracegrpc.WithInsecure())
	}

	// Bound the dial so a missing collector cannot hang startup.
	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return otlptracegrpc.New(dialCtx, opts...)
}

func samplerFromRatio(ratio float64) sdktrace.Sampler {
	switch {
	case ratio >= 1.0:
		return sdktrace.AlwaysSample()
	case ratio <= 0.0:
		return sdktrace.NeverSample()
	default:
		return sdktrace.TraceIDRatioBased(ratio)
	}
}

func installNoop() {
	otel.SetTracerProvider(noop.NewTracerProvider())
}

func noopShutdown(context.Context) error { return nil }
