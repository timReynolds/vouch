package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoad_ExpandsEnvVarsInYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	contents := `
server:
  listen_addr: "127.0.0.1:18080"
  public_url: "http://127.0.0.1:18080"
ecosystems:
  npm:
    enabled: true
    upstream: "https://registry.npmjs.org/"
    path_prefix: "/npm/"
audit:
  driver: "postgres"
  dsn: "${VOUCH_TEST_LOAD_DSN}"
`
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("env set", func(t *testing.T) {
		t.Setenv("VOUCH_TEST_LOAD_DSN", "postgres://user:pass@localhost:5432/audit")
		cfg, err := Load(path)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.Audit.DSN != "postgres://user:pass@localhost:5432/audit" {
			t.Errorf("DSN = %q, want expanded value", cfg.Audit.DSN)
		}
	})

	t.Run("env unset expands to empty", func(t *testing.T) {
		os.Unsetenv("VOUCH_TEST_LOAD_DSN")
		cfg, err := Load(path)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.Audit.DSN != "" {
			t.Errorf("DSN = %q, want empty string when env is unset", cfg.Audit.DSN)
		}
	})
}

func TestLoad_DerivesPublicURLFromListenAddr(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	contents := `
server:
  listen_addr: "0.0.0.0:18080"
ecosystems:
  npm:
    enabled: true
    upstream: "https://registry.npmjs.org/"
    path_prefix: "/npm/"
`
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.PublicURL != "http://0.0.0.0:18080" {
		t.Fatalf("PublicURL = %q, want derived listen addr", cfg.Server.PublicURL)
	}
}
