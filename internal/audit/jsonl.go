package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"

	otelpkg "github.com/timreynolds/vouch/internal/otel"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

type JSONLRecorder struct {
	mu   sync.Mutex
	file *os.File
}

func NewJSONLRecorder(path string) (*JSONLRecorder, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	return &JSONLRecorder{file: file}, nil
}

func (r *JSONLRecorder) Record(ctx context.Context, entry Entry) error {
	_, span := otel.Tracer(otelpkg.TracerName).Start(ctx, "audit.record.jsonl")
	defer span.End()
	span.SetAttributes(
		attribute.String("vouch.ecosystem", entry.Ecosystem),
		attribute.String("vouch.package", entry.Package),
		attribute.String("vouch.version", entry.Version),
	)
	if entry.TraceID == "" {
		if traceID := traceIDFromContext(ctx); traceID != "" {
			entry.TraceID = traceID
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if err := json.NewEncoder(r.file).Encode(entry); err != nil {
		span.RecordError(err)
		return err
	}
	return r.file.Sync()
}

func traceIDFromContext(ctx context.Context) string {
	sc := trace.SpanContextFromContext(ctx)
	if !sc.IsValid() {
		return ""
	}
	return sc.TraceID().String()
}

func (r *JSONLRecorder) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.file.Close()
}
