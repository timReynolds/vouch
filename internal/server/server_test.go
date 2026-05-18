package server

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/timreynolds/vouch/internal/audit"
	"github.com/timreynolds/vouch/internal/config"
	"github.com/timreynolds/vouch/internal/truststate"
)

func TestNewExposesMetricsEndpoint(t *testing.T) {
	cfg := config.Default()
	cfg.Cache.ObjectStore.Driver = "noop"

	handler, err := New(cfg, audit.NewNoopRecorder(), truststate.NewNoopStore(), nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", resp.Code, resp.Body.String())
	}
}

func TestGoModuleProxyZipUsesInfoTimestampForCooldown(t *testing.T) {
	zipBody := []byte("not a real zip; proxy policy does not inspect Go zip hashes")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/golang.org/x/mod/@v/v0.35.0.info":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"Version":"v0.35.0","Time":"2026-04-01T00:00:00Z"}`))
		case "/golang.org/x/mod/@v/v0.35.0.zip":
			w.Header().Set("Content-Type", "application/zip")
			_, _ = w.Write(zipBody)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	cfg := config.Default()
	cfg.Cache.ObjectStore.Driver = "noop"
	cfg.Policy.CooldownDays = 7
	cfg.Ecosystems = map[string]config.EcosystemConfig{
		"go": {
			Enabled:    true,
			Upstream:   upstream.URL,
			PathPrefix: "/go/",
		},
	}
	handler, err := New(cfg, audit.NewNoopRecorder(), truststate.NewNoopStore(), nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/go/golang.org/x/mod/@v/v0.35.0.zip", nil)
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", resp.Code, resp.Body.String())
	}
	if got := resp.Body.Bytes(); string(got) != string(zipBody) {
		t.Fatalf("zip body = %q, want %q", got, zipBody)
	}
}

// TestCatchAll404 pins the unified 404 body for paths that don't
// match a known status endpoint or ecosystem prefix. Before the
// catch-all handler, Go's mux served its default "404 page not found"
// plain-text body — generic and inconsistent with the adapter-formatted
// 404s on known ecosystem paths.
func TestCatchAll404(t *testing.T) {
	cfg := config.Default()
	cfg.Cache.ObjectStore.Driver = "noop"
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler, err := New(cfg, audit.NewNoopRecorder(), truststate.NewNoopStore(), nil, nil, logger)
	if err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{"/", "/foo", "/random/garbage", "/api/v1/whatever"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, req)
		if resp.Code != http.StatusNotFound {
			t.Fatalf("%s status = %d, want 404", path, resp.Code)
		}
		body := resp.Body.String()
		if strings.Contains(body, "404 page not found") {
			t.Fatalf("%s leaked Go's default 404 body: %q", path, body)
		}
		if !strings.Contains(body, "not a registry path") {
			t.Fatalf("%s body = %q, want \"not a registry path\"", path, body)
		}
	}
}

// TestStatusEndpointsRejectNonGet pins that the status / probe
// endpoints reject POST/PUT/DELETE with 405 + Allow: GET, HEAD. Before
// the getOnly wrapper, POST /metrics returned 200 with the Prometheus
// payload, POST /readyz returned the readiness JSON, etc. — the
// handlers ignored r.Method entirely, which is RFC-inconsistent with
// the proxy endpoints and lets clients accidentally send large bodies
// that the server then reads (bounded by max_request_body_kb, but
// still wasted work).
func TestStatusEndpointsRejectNonGet(t *testing.T) {
	cfg := config.Default()
	cfg.Cache.ObjectStore.Driver = "noop"

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	readiness := NewReadiness(logger)
	handler, err := New(cfg, audit.NewNoopRecorder(), truststate.NewNoopStore(), nil, readiness, logger)
	if err != nil {
		t.Fatal(err)
	}

	routes := []string{"/metrics", "/livez", "/healthz", "/readyz", "/version"}
	for _, route := range routes {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
			route, method := route, method
			t.Run(method+" "+route, func(t *testing.T) {
				req := httptest.NewRequest(method, route, nil)
				resp := httptest.NewRecorder()
				handler.ServeHTTP(resp, req)
				if resp.Code != http.StatusMethodNotAllowed {
					t.Fatalf("status = %d, want 405", resp.Code)
				}
				if got := resp.Header().Get("Allow"); got != "GET, HEAD" {
					t.Fatalf("Allow = %q, want %q", got, "GET, HEAD")
				}
			})
		}
		// HEAD should still work (load balancer probes).
		t.Run("HEAD "+route, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodHead, route, nil)
			resp := httptest.NewRecorder()
			handler.ServeHTTP(resp, req)
			if resp.Code != http.StatusOK {
				t.Fatalf("HEAD %s status = %d, want 200", route, resp.Code)
			}
		})
	}
}

// TestNosniffOnEveryRoute pins the README contract that "every response
// sets X-Content-Type-Options: nosniff" — without the top-level
// middleware, /metrics / /livez / /healthz used to ship the header
// missing because only proxy.ServeHTTP and versionHandler set it. The
// middleware also guarantees exactly ONE value (not duplicated) when a
// sub-handler also sets it.
func TestNosniffOnEveryRoute(t *testing.T) {
	cfg := config.Default()
	cfg.Cache.ObjectStore.Driver = "noop"

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	readiness := NewReadiness(logger)
	handler, err := New(cfg, audit.NewNoopRecorder(), truststate.NewNoopStore(), nil, readiness, logger)
	if err != nil {
		t.Fatal(err)
	}

	routes := []string{"/metrics", "/livez", "/healthz", "/readyz", "/version"}
	for _, route := range routes {
		route := route
		t.Run(route, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, route, nil)
			resp := httptest.NewRecorder()
			handler.ServeHTTP(resp, req)
			values := resp.Result().Header.Values("X-Content-Type-Options")
			if len(values) == 0 {
				t.Fatalf("%s missing X-Content-Type-Options header", route)
			}
			if len(values) > 1 {
				t.Fatalf("%s has %d X-Content-Type-Options values, want 1: %v", route, len(values), values)
			}
			if values[0] != "nosniff" {
				t.Fatalf("%s X-Content-Type-Options = %q, want %q", route, values[0], "nosniff")
			}
		})
	}
}

func TestNewExposesVersionEndpoint(t *testing.T) {
	cfg := config.Default()
	cfg.Cache.ObjectStore.Driver = "noop"

	handler, err := New(cfg, audit.NewNoopRecorder(), truststate.NewNoopStore(), nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/version", nil)
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", resp.Code, resp.Body.String())
	}
	if ct := resp.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	if got := resp.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
	// Body must parse as JSON and contain the Go version. Revision is
	// only present when built from a git tree (so optional in tests).
	var v map[string]any
	if err := json.Unmarshal(resp.Body.Bytes(), &v); err != nil {
		t.Fatalf("response body is not JSON: %v (body=%q)", err, resp.Body.String())
	}
	if g, _ := v["go"].(string); g == "" {
		t.Fatalf("response missing 'go' field: %v", v)
	}
	// modified is omitempty: when present it must be the boolean true.
	// The README documents that a clean-tree build elides the key entirely
	// rather than emitting "modified": false.
	if raw, ok := v["modified"]; ok {
		b, isBool := raw.(bool)
		if !isBool || !b {
			t.Fatalf("modified field, when present, must be true; got %v (%T)", raw, raw)
		}
	}
}
