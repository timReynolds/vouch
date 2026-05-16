//go:build integration

package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/timreynolds/vouch/internal/audit"
	"github.com/timreynolds/vouch/internal/config"
	"github.com/timreynolds/vouch/internal/truststate"
)

// TestLiveNPMMetadataSmokeTest hits the real npm registry through the proxy.
// Run with: go test -tags=integration ./internal/server -run TestLiveNPM
func TestLiveNPMMetadataSmokeTest(t *testing.T) {
	cfg := config.Default()
	cfg.Server.ListenAddr = "127.0.0.1:0"
	cfg.Server.PublicURL = "http://proxy.test"
	cfg.Cache.ObjectStore.Driver = "filesystem"
	cfg.Cache.ObjectStore.Root = t.TempDir()
	cfg.Cache.MetadataTTLSeconds = 60
	cfg.Audit.Driver = "noop"
	cfg.Policy.CooldownDays = 0
	cfg.Ecosystems = map[string]config.EcosystemConfig{
		"npm": {
			Enabled:    true,
			Upstream:   "https://registry.npmjs.org/",
			PathPrefix: "/npm/",
		},
	}

	handler, err := New(cfg, audit.NewNoopRecorder(), truststate.NewNoopStore(), nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	proxyServer := httptest.NewServer(handler)
	defer proxyServer.Close()

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(proxyServer.URL + "/npm/is-number")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, body = %s", resp.StatusCode, string(body))
	}

	var metadata struct {
		Name     string                 `json:"name"`
		Versions map[string]interface{} `json:"versions"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&metadata); err != nil {
		t.Fatal(err)
	}
	if metadata.Name != "is-number" {
		t.Fatalf("name = %q, want is-number", metadata.Name)
	}
	if len(metadata.Versions) == 0 {
		t.Fatalf("expected at least one version, got none")
	}

	// Spot-check that one version's tarball URL was rewritten to point at the proxy.
	versionAny, ok := metadata.Versions["7.0.0"]
	if !ok {
		t.Skip("is-number@7.0.0 not present in live metadata")
	}
	version, ok := versionAny.(map[string]interface{})
	if !ok {
		t.Fatalf("version 7.0.0 not an object: %#v", versionAny)
	}
	dist, ok := version["dist"].(map[string]interface{})
	if !ok {
		t.Fatalf("dist missing: %#v", version)
	}
	tarball, _ := dist["tarball"].(string)
	if !strings.HasPrefix(tarball, "http://proxy.test/npm/") {
		t.Fatalf("tarball URL not rewritten: %q", tarball)
	}
}

// TestLiveNPMInstallSmokeTest proves the proxy loop against the real npm CLI.
// Run with: go test -tags=integration ./internal/server -run TestLiveNPMInstall
func TestLiveNPMInstallSmokeTest(t *testing.T) {
	npmPath, err := exec.LookPath("npm")
	if err != nil {
		t.Skip("npm not found in PATH")
	}
	proxyServer := newLiveProxyServer(t, map[string]config.EcosystemConfig{
		"npm": {
			Enabled:    true,
			Upstream:   "https://registry.npmjs.org/",
			PathPrefix: "/npm/",
		},
	})
	defer proxyServer.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	workDir := t.TempDir()
	cmd := exec.CommandContext(ctx, npmPath,
		"install",
		"--registry="+proxyServer.URL+"/npm/",
		"--ignore-scripts",
		"--no-audit",
		"--no-fund",
		"--package-lock=false",
		"is-number@7.0.0",
	)
	cmd.Dir = workDir
	cmd.Env = append(os.Environ(), "npm_config_cache="+t.TempDir())
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("npm install failed: %v\n%s", err, string(output))
	}
}

// TestLivePipInstallSmokeTest proves the PyPI Simple API path against pip.
// Run with: go test -tags=integration ./internal/server -run TestLivePipInstall
func TestLivePipInstallSmokeTest(t *testing.T) {
	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not found in PATH")
	}
	if output, err := exec.Command(pythonPath, "-m", "pip", "--version").CombinedOutput(); err != nil {
		t.Skipf("python3 -m pip unavailable: %v\n%s", err, string(output))
	}
	proxyServer := newLiveProxyServer(t, map[string]config.EcosystemConfig{
		"pypi": {
			Enabled:    true,
			Upstream:   "https://pypi.org/",
			PathPrefix: "/pypi/",
		},
	})
	defer proxyServer.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, pythonPath,
		"-m", "pip", "install",
		"--index-url="+proxyServer.URL+"/pypi/simple/",
		"--no-deps",
		"--no-cache-dir",
		"--target", t.TempDir(),
		"requests==2.32.3",
	)
	cmd.Env = os.Environ()
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("pip install failed: %v\n%s", err, string(output))
	}
}

// TestLiveMavenMetadataSmokeTest hits the real Maven Central repository through
// the proxy. Run with:
//
//	go test -tags=integration ./internal/server -run TestLiveMaven
func TestLiveMavenMetadataSmokeTest(t *testing.T) {
	cfg := config.Default()
	cfg.Server.ListenAddr = "127.0.0.1:0"
	cfg.Server.PublicURL = "http://proxy.test"
	cfg.Cache.ObjectStore.Driver = "filesystem"
	cfg.Cache.ObjectStore.Root = t.TempDir()
	cfg.Cache.MetadataTTLSeconds = 60
	cfg.Audit.Driver = "noop"
	cfg.Policy.CooldownDays = 0
	cfg.Ecosystems = map[string]config.EcosystemConfig{
		"maven": {
			Enabled:    true,
			Upstream:   "https://repo1.maven.org/maven2/",
			PathPrefix: "/maven/",
		},
	}

	handler, err := New(cfg, audit.NewNoopRecorder(), truststate.NewNoopStore(), nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	proxyServer := httptest.NewServer(handler)
	defer proxyServer.Close()

	client := &http.Client{Timeout: 60 * time.Second}

	// 1. maven-metadata.xml for org.slf4j:slf4j-api.
	metaResp, err := client.Get(proxyServer.URL + "/maven/org/slf4j/slf4j-api/maven-metadata.xml")
	if err != nil {
		t.Fatal(err)
	}
	defer metaResp.Body.Close()
	if metaResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(metaResp.Body)
		t.Fatalf("maven-metadata status = %d, body = %s", metaResp.StatusCode, string(body))
	}
	metaBody, err := io.ReadAll(metaResp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var metadata struct {
		ArtifactID string `xml:"artifactId"`
		GroupID    string `xml:"groupId"`
	}
	if err := xml.Unmarshal(metaBody, &metadata); err != nil {
		t.Fatalf("parse maven-metadata.xml: %v\nbody=%s", err, string(metaBody))
	}
	if metadata.ArtifactID != "slf4j-api" {
		t.Fatalf("artifactId = %q, want slf4j-api", metadata.ArtifactID)
	}

	// 2. Pinned .jar artifact (stable historical release).
	jarResp, err := client.Get(proxyServer.URL + "/maven/org/slf4j/slf4j-api/1.7.36/slf4j-api-1.7.36.jar")
	if err != nil {
		t.Fatal(err)
	}
	defer jarResp.Body.Close()
	if jarResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(jarResp.Body)
		t.Fatalf("jar status = %d, body = %s", jarResp.StatusCode, string(body))
	}
	jarBody, err := io.ReadAll(jarResp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if len(jarBody) == 0 {
		t.Fatalf("jar body is empty")
	}
	// JAR files are ZIP archives; verify the local-file-header magic bytes.
	if len(jarBody) < 4 || jarBody[0] != 'P' || jarBody[1] != 'K' {
		t.Fatalf("jar body does not start with ZIP magic bytes: % x", jarBody[:min(8, len(jarBody))])
	}
}

// TestLiveRubygemsCompactIndexSmokeTest hits the real index.rubygems.org through
// the proxy and verifies the compact-index response shape. Run with:
//
//	go test -tags=integration ./internal/server -run TestLiveRubygemsCompactIndex
func TestLiveRubygemsCompactIndexSmokeTest(t *testing.T) {
	cfg := config.Default()
	cfg.Server.ListenAddr = "127.0.0.1:0"
	cfg.Server.PublicURL = "http://proxy.test"
	cfg.Cache.ObjectStore.Driver = "filesystem"
	cfg.Cache.ObjectStore.Root = t.TempDir()
	cfg.Cache.MetadataTTLSeconds = 60
	cfg.Audit.Driver = "noop"
	cfg.Policy.CooldownDays = 0
	cfg.Ecosystems = map[string]config.EcosystemConfig{
		"rubygems": {
			Enabled:    true,
			Upstream:   "https://index.rubygems.org/",
			PathPrefix: "/rubygems/",
		},
	}

	handler, err := New(cfg, audit.NewNoopRecorder(), truststate.NewNoopStore(), nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	proxyServer := httptest.NewServer(handler)
	defer proxyServer.Close()

	client := &http.Client{Timeout: 60 * time.Second}

	// 1. /rubygems/info/rake — compact-index per-gem file.
	infoResp, err := client.Get(proxyServer.URL + "/rubygems/info/rake")
	if err != nil {
		t.Fatal(err)
	}
	defer infoResp.Body.Close()
	if infoResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(infoResp.Body)
		t.Fatalf("info/rake status = %d, body = %s", infoResp.StatusCode, string(body))
	}
	infoBody, err := io.ReadAll(infoResp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(infoBody, []byte("---")) {
		t.Fatalf("info/rake body missing compact-index header %q: %s", "---", string(infoBody))
	}
	checksumLine := regexp.MustCompile(`\d+\.\d+\.\d+ .*\|checksum:`)
	if !checksumLine.Match(infoBody) {
		t.Fatalf("info/rake body has no version|checksum: line:\n%s", string(infoBody))
	}

	// /rubygems/versions and /names are the global compact-index manifests
	// — multi-megabyte and frequently growing. We rely on /info/rake (above)
	// to validate the per-gem path; fetching the global manifests in CI
	// gives flaky timeouts and no additional coverage.
}

// TestLiveCratesSmokeTest hits the real index.crates.io / static.crates.io
// through the proxy. Run with:
//
//	go test -tags=integration ./internal/server -run TestLiveCrates
func TestLiveCratesSmokeTest(t *testing.T) {
	cfg := config.Default()
	cfg.Server.ListenAddr = "127.0.0.1:0"
	cfg.Server.PublicURL = "http://proxy.test"
	cfg.Cache.ObjectStore.Driver = "filesystem"
	cfg.Cache.ObjectStore.Root = t.TempDir()
	cfg.Cache.MetadataTTLSeconds = 60
	cfg.Audit.Driver = "noop"
	cfg.Policy.CooldownDays = 0
	cfg.Ecosystems = map[string]config.EcosystemConfig{
		"crates": {
			Enabled:    true,
			Upstream:   "https://index.crates.io/",
			PathPrefix: "/crates/",
		},
	}

	handler, err := New(cfg, audit.NewNoopRecorder(), truststate.NewNoopStore(), nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	proxyServer := httptest.NewServer(handler)
	defer proxyServer.Close()

	client := &http.Client{Timeout: 60 * time.Second}

	// 1. /crates/config.json — sparse-index discovery doc with `dl` rewritten
	//    to point at the proxy's blob route.
	cfgResp, err := client.Get(proxyServer.URL + "/crates/config.json")
	if err != nil {
		t.Fatal(err)
	}
	defer cfgResp.Body.Close()
	if cfgResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(cfgResp.Body)
		t.Fatalf("config.json status = %d, body = %s", cfgResp.StatusCode, string(body))
	}
	var sparseConfig map[string]any
	if err := json.NewDecoder(cfgResp.Body).Decode(&sparseConfig); err != nil {
		t.Fatalf("decode config.json: %v", err)
	}
	dl, _ := sparseConfig["dl"].(string)
	wantDL := "http://proxy.test/crates/blobs/{crate}/{crate}-{version}.crate"
	if dl != wantDL {
		t.Fatalf("config.json dl = %q, want %q", dl, wantDL)
	}

	// 2. /crates/index/se/rd/serde — JSONL sparse-index file.
	idxResp, err := client.Get(proxyServer.URL + "/crates/index/se/rd/serde")
	if err != nil {
		t.Fatal(err)
	}
	defer idxResp.Body.Close()
	if idxResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(idxResp.Body)
		t.Fatalf("index/se/rd/serde status = %d, body = %s", idxResp.StatusCode, string(body))
	}
	scanner := bufio.NewScanner(idxResp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	foundSerdeEntry := false
	for scanner.Scan() {
		var entry struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
			t.Fatalf("parse sparse-index JSONL line %q: %v", scanner.Text(), err)
		}
		if entry.Name == "serde" {
			foundSerdeEntry = true
			break
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan sparse-index body: %v", err)
	}
	if !foundSerdeEntry {
		t.Fatalf("no JSONL line with name=serde in sparse-index body")
	}

	// 3. /crates/blobs/serde/serde-1.0.0.crate — gzipped tar artifact.
	blobResp, err := client.Get(proxyServer.URL + "/crates/blobs/serde/serde-1.0.0.crate")
	if err != nil {
		t.Fatal(err)
	}
	defer blobResp.Body.Close()
	if blobResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(blobResp.Body)
		t.Fatalf(".crate status = %d, body = %s", blobResp.StatusCode, string(body))
	}
	magic := make([]byte, 2)
	if _, err := io.ReadFull(blobResp.Body, magic); err != nil {
		t.Fatalf("read .crate gzip magic: %v", err)
	}
	if magic[0] != 0x1F || magic[1] != 0x8B {
		t.Fatalf(".crate body does not start with gzip magic bytes: % x", magic)
	}
}

func newLiveProxyServer(t *testing.T, ecosystems map[string]config.EcosystemConfig) *httptest.Server {
	t.Helper()
	proxyServer := httptest.NewUnstartedServer(nil)
	cfg := config.Default()
	cfg.Server.ListenAddr = "127.0.0.1:0"
	cfg.Server.PublicURL = "http://" + proxyServer.Listener.Addr().String()
	cfg.Cache.ObjectStore.Driver = "filesystem"
	cfg.Cache.ObjectStore.Root = t.TempDir()
	cfg.Cache.MetadataTTLSeconds = 60
	cfg.Audit.Driver = "noop"
	cfg.Policy.CooldownDays = 0
	cfg.Ecosystems = ecosystems

	handler, err := New(cfg, audit.NewNoopRecorder(), truststate.NewNoopStore(), nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	proxyServer.Config.Handler = handler
	proxyServer.Start()
	return proxyServer
}
