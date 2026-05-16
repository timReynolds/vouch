// Package config loads YAML configuration for vouch.
//
// Environment variable interpolation: ${VAR} and $VAR references in the
// YAML are replaced with the process environment via os.ExpandEnv before
// unmarshaling. This lets the Helm chart inject secrets (Postgres DSN,
// cloud credentials) without ever putting them in values.yaml — the
// container reads e.g. VOUCH_AUDIT_DSN from a Secret and the ConfigMap
// references it via `dsn: ${VOUCH_AUDIT_DSN}`.
package config

import (
	"errors"
	"os"

	"gopkg.in/yaml.v3"
)

func Load(path string) (Config, error) {
	cfg := Default()
	if path == "" {
		return cfg, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Config{}, err
		}
		return Config{}, err
	}
	// Let ApplyDefaults derive public_url from a file-provided listen_addr
	// when the YAML omits public_url. Starting from Default() is still useful
	// for nested defaults, but keeping the default PublicURL here would pin
	// rewrites to 127.0.0.1:8080 even when listen_addr changed.
	cfg.Server.PublicURL = ""
	data = []byte(os.ExpandEnv(string(data)))
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return Config{}, err
	}
	cfg.ApplyDefaults()
	if err := cfg.Cache.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}
