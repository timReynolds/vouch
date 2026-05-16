package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReadiness_NoChecks_Ready(t *testing.T) {
	r := NewReadiness(slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.Start(context.Background())

	resp := httptest.NewRecorder()
	r.Handler().ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", resp.Code, resp.Body.String())
	}
}

func TestReadiness_FailingCheckReports503(t *testing.T) {
	r := NewReadiness(slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.Register("db", func(context.Context) error { return errors.New("connection refused") })
	r.Start(context.Background())

	resp := httptest.NewRecorder()
	r.Handler().ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if resp.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body=%s", resp.Code, resp.Body.String())
	}
	if !strings.Contains(resp.Body.String(), "connection refused") {
		t.Errorf("body should mention the check error, got %s", resp.Body.String())
	}
}

func TestReadiness_DrainAlwaysReports503(t *testing.T) {
	r := NewReadiness(slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.Register("db", func(context.Context) error { return nil })
	r.Start(context.Background())

	resp := httptest.NewRecorder()
	r.Handler().ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if resp.Code != http.StatusOK {
		t.Fatalf("status before drain = %d, want 200", resp.Code)
	}

	r.Drain()
	resp = httptest.NewRecorder()
	r.Handler().ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if resp.Code != http.StatusServiceUnavailable {
		t.Errorf("status after drain = %d, want 503", resp.Code)
	}
	if !strings.Contains(resp.Body.String(), "draining") {
		t.Errorf("body should mention draining, got %s", resp.Body.String())
	}
}
