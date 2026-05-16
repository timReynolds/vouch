package cel

import (
	_ "embed"
	"fmt"
	"os"
	"sync"

	"gopkg.in/yaml.v3"
)

// Bundle is the parsed shape of a policy bundle YAML file. Each phase is a
// list of rules evaluated in order; the first match wins.
type Bundle struct {
	PreFetch  []Rule `yaml:"pre_fetch"`
	PostFetch []Rule `yaml:"post_fetch"`
}

// Rule is a single CEL-backed policy rule. When `When` evaluates to true,
// the rule's Decision is returned with Reason / TTL / Required computed
// from their respective CEL expressions.
type Rule struct {
	ID       string            `yaml:"id"`
	When     string            `yaml:"when"`
	Decision string            `yaml:"decision"`
	Reason   string            `yaml:"reason"`
	TTL      string            `yaml:"ttl,omitempty"`
	Required map[string]string `yaml:"required,omitempty"`
}

//go:embed default_bundle.yaml
var defaultBundleYAML []byte

var defaultBundle = sync.OnceValues(func() (*Bundle, error) {
	return ParseBundle(defaultBundleYAML)
})

// DefaultBundle returns the built-in bundle that reproduces the historical
// hardcoded policy behavior. Operators who haven't configured a custom
// bundle get this. The returned *Bundle is shared; callers must not mutate
// it.
func DefaultBundle() (*Bundle, error) {
	return defaultBundle()
}

// ParseBundle unmarshals a YAML bundle. CEL compilation happens later in
// New; this just enforces the document shape.
func ParseBundle(data []byte) (*Bundle, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("policy bundle is empty")
	}
	var b Bundle
	if err := yaml.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("parse policy bundle: %w", err)
	}
	if len(b.PreFetch) == 0 && len(b.PostFetch) == 0 {
		return nil, fmt.Errorf("policy bundle has no rules")
	}
	return &b, nil
}

// LoadBundle reads a YAML bundle from disk.
func LoadBundle(path string) (*Bundle, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy bundle %s: %w", path, err)
	}
	return ParseBundle(data)
}
