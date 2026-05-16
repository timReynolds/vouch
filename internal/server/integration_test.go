package server

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/timreynolds/vouch/internal/audit"
	"github.com/timreynolds/vouch/internal/config"
	"github.com/timreynolds/vouch/internal/ecosystem/pypi"
	"github.com/timreynolds/vouch/internal/truststate"
)

func TestServerFullStackNPMFlow(t *testing.T) {
	tarball := []byte("integration npm tarball bytes")
	upstreamServer, upstreamState := npmUpstreamWithState(t, "is-number", "7.0.0", time.Now().Add(-30*24*time.Hour), tarball, nil)
	defer upstreamServer.Close()

	cfg := buildIntegrationConfig(t, upstreamServer.URL, "", false)
	handler := newIntegrationHandler(t, cfg)
	proxyServer := httptest.NewServer(handler)
	defer proxyServer.Close()

	t.Run("healthz", func(t *testing.T) {
		resp := mustGet(t, proxyServer.URL+"/healthz")
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("healthz status = %d", resp.StatusCode)
		}
	})

	t.Run("metadata is rewritten to point at the proxy", func(t *testing.T) {
		resp := mustGet(t, proxyServer.URL+"/npm/is-number")
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("metadata status = %d", resp.StatusCode)
		}
		body, _ := io.ReadAll(resp.Body)
		if !strings.Contains(string(body), cfg.Server.PublicURL+"/npm/is-number/-/is-number-7.0.0.tgz") {
			t.Fatalf("rewritten tarball URL missing in metadata: %s", string(body))
		}
	})

	t.Run("tarball flows through proxy with verification", func(t *testing.T) {
		resp := mustGet(t, proxyServer.URL+"/npm/is-number/-/is-number-7.0.0.tgz")
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("tarball status = %d", resp.StatusCode)
		}
		body, _ := io.ReadAll(resp.Body)
		if string(body) != string(tarball) {
			t.Fatalf("tarball body mismatch (len got=%d want=%d)", len(body), len(tarball))
		}
	})

	t.Run("metrics endpoint reports vouch counters after traffic", func(t *testing.T) {
		resp := mustGet(t, proxyServer.URL+"/metrics")
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("metrics status = %d", resp.StatusCode)
		}
		body, _ := io.ReadAll(resp.Body)
		if !strings.Contains(string(body), "vouch_requests_total") {
			t.Fatalf("metrics body missing vouch_requests_total; got: %s", string(body))
		}
	})

	if got := upstreamState.tarballRequests(); got != 1 {
		t.Fatalf("upstream tarball requests = %d, want 1", got)
	}
}

func TestServerFullStackPyPIFlow(t *testing.T) {
	distribution := []byte("integration pypi distribution bytes")
	upstreamServer, upstreamState := pypiUpstreamWithState(t, "sample-project", "1.0.0", time.Now().Add(-30*24*time.Hour), distribution, nil)
	defer upstreamServer.Close()

	cfg := buildIntegrationConfig(t, "", upstreamServer.URL, true)
	handler := newIntegrationHandler(t, cfg)
	proxyServer := httptest.NewServer(handler)
	defer proxyServer.Close()

	resp := mustGet(t, proxyServer.URL+"/pypi/sample-project/json")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("metadata status = %d", resp.StatusCode)
	}
	var metadata struct {
		URLs []pypi.ReleaseFile `json:"urls"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&metadata); err != nil {
		t.Fatal(err)
	}
	if len(metadata.URLs) != 1 {
		t.Fatalf("metadata urls = %d, want 1", len(metadata.URLs))
	}
	if !strings.HasPrefix(metadata.URLs[0].URL, cfg.Server.PublicURL+"/pypi/sample-project/1.0.0/files/_external/http/") {
		t.Fatalf("PyPI file URL not rewritten: %s", metadata.URLs[0].URL)
	}

	rewrittenPath := strings.TrimPrefix(metadata.URLs[0].URL, cfg.Server.PublicURL)
	distResp := mustGet(t, proxyServer.URL+rewrittenPath)
	defer distResp.Body.Close()
	if distResp.StatusCode != http.StatusOK {
		t.Fatalf("distribution status = %d", distResp.StatusCode)
	}
	body, _ := io.ReadAll(distResp.Body)
	if string(body) != string(distribution) {
		t.Fatalf("distribution body mismatch")
	}
	if got := upstreamState.distributionRequests(); got != 1 {
		t.Fatalf("upstream distribution requests = %d, want 1", got)
	}
}

func TestServerFullStackCooldownDenies(t *testing.T) {
	tarball := []byte("fresh tarball")
	upstreamServer, upstreamState := npmUpstreamWithState(t, "fresh-pkg", "0.0.1", time.Now().Add(-1*time.Hour), tarball, nil)
	defer upstreamServer.Close()

	cfg := buildIntegrationConfig(t, upstreamServer.URL, "", false)
	handler := newIntegrationHandler(t, cfg)
	proxyServer := httptest.NewServer(handler)
	defer proxyServer.Close()

	resp := mustGet(t, proxyServer.URL+"/npm/fresh-pkg/-/fresh-pkg-0.0.1.tgz")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if got := upstreamState.tarballRequests(); got != 0 {
		t.Fatalf("upstream was contacted despite cooldown: %d requests", got)
	}
}

func buildIntegrationConfig(t *testing.T, npmUpstream, pypiUpstream string, enablePyPI bool) config.Config {
	t.Helper()
	cfg := config.Default()
	cfg.Server.ListenAddr = "127.0.0.1:0"
	cfg.Server.PublicURL = "http://proxy.test"
	cfg.Cache.ObjectStore.Driver = "filesystem"
	cfg.Cache.ObjectStore.Root = t.TempDir()
	cfg.Cache.MetadataTTLSeconds = 60
	cfg.Audit.Driver = "noop"

	ecosystems := map[string]config.EcosystemConfig{}
	if npmUpstream != "" {
		ecosystems["npm"] = config.EcosystemConfig{
			Enabled:    true,
			Upstream:   npmUpstream,
			PathPrefix: "/npm/",
		}
	}
	if pypiUpstream != "" && enablePyPI {
		ecosystems["pypi"] = config.EcosystemConfig{
			Enabled:    true,
			Upstream:   pypiUpstream,
			PathPrefix: "/pypi/",
		}
	}
	cfg.Ecosystems = ecosystems
	return cfg
}

func newIntegrationHandler(t *testing.T, cfg config.Config) http.Handler {
	t.Helper()
	handler, err := New(cfg, audit.NewNoopRecorder(), truststate.NewNoopStore(), nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func mustGet(t *testing.T, url string) *http.Response {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}
