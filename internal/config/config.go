package config

import (
	"fmt"
	"net"
	"strings"
	"time"
)

type Config struct {
	Server     ServerConfig               `yaml:"server"`
	Ecosystems map[string]EcosystemConfig `yaml:"ecosystems"`
	Policy     PolicyConfig               `yaml:"policy"`
	Audit      AuditConfig                `yaml:"audit"`
	Cache      CacheConfig                `yaml:"cache"`
	OTel       OTelConfig                 `yaml:"otel"`
	TrustState TrustStateConfig           `yaml:"trust_state"`
}

type ServerConfig struct {
	ListenAddr          string `yaml:"listen_addr"`
	PublicURL           string `yaml:"public_url"`
	ReadTimeoutSeconds  int    `yaml:"read_timeout_seconds"`
	WriteTimeoutSeconds int    `yaml:"write_timeout_seconds"`
	IdleTimeoutSeconds  int    `yaml:"idle_timeout_seconds"`
	MaxHeaderKB         int    `yaml:"max_header_kb"`
	MaxRequestBodyKB    int    `yaml:"max_request_body_kb"`
	DrainSeconds        int    `yaml:"drain_seconds"`
	ShutdownSeconds     int    `yaml:"shutdown_seconds"`
}

// Defaults applied by EffectiveTimeouts when a knob is zero. They are
// intentionally conservative for a pull-through registry proxy: tarballs
// can take tens of seconds on slow upstream connections, so WriteTimeout
// is generous; ReadTimeout is shorter because Vouch only handles
// GET/HEAD; idle is short to evict slow-loris connections quickly.
const (
	DefaultReadTimeout     = 30 * time.Second
	DefaultWriteTimeout    = 60 * time.Second
	DefaultIdleTimeout     = 5 * time.Second
	DefaultMaxHeaderBytes  = 64 * 1024
	DefaultMaxRequestBytes = 1 * 1024 * 1024
)

// EffectiveTimeouts returns the configured timeouts and max header bytes,
// substituting the package defaults when a field is zero.
func (s ServerConfig) EffectiveTimeouts() (read, write, idle time.Duration, maxHeaderBytes int) {
	read = DefaultReadTimeout
	write = DefaultWriteTimeout
	idle = DefaultIdleTimeout
	maxHeaderBytes = DefaultMaxHeaderBytes
	if s.ReadTimeoutSeconds > 0 {
		read = time.Duration(s.ReadTimeoutSeconds) * time.Second
	}
	if s.WriteTimeoutSeconds > 0 {
		write = time.Duration(s.WriteTimeoutSeconds) * time.Second
	}
	if s.IdleTimeoutSeconds > 0 {
		idle = time.Duration(s.IdleTimeoutSeconds) * time.Second
	}
	if s.MaxHeaderKB > 0 {
		maxHeaderBytes = s.MaxHeaderKB * 1024
	}
	return
}

// EffectiveMaxRequestBodyBytes returns the per-request body limit in
// bytes, substituting DefaultMaxRequestBytes when MaxRequestBodyKB is zero.
func (s ServerConfig) EffectiveMaxRequestBodyBytes() int64 {
	if s.MaxRequestBodyKB > 0 {
		return int64(s.MaxRequestBodyKB) * 1024
	}
	return DefaultMaxRequestBytes
}

type EcosystemConfig struct {
	Enabled    bool   `yaml:"enabled"`
	Upstream   string `yaml:"upstream"`
	PathPrefix string `yaml:"path_prefix"`

	// HideDeniedVersions, when true, strips policy-denied versions from npm
	// packument responses so clients never attempt to install them. Ignored
	// by ecosystems other than npm.
	HideDeniedVersions *bool `yaml:"hide_denied_versions,omitempty"`
}

type PolicyConfig struct {
	CooldownDays            int                      `yaml:"cooldown_days"`
	AllowUnknownPublishTime bool                     `yaml:"allow_unknown_publish_time"`
	Capabilities            PolicyCapabilitiesConfig `yaml:"capabilities"`
	Bundle                  PolicyBundleConfig       `yaml:"bundle"`
}

type PolicyCapabilitiesConfig struct {
	RequireProvenance bool `yaml:"require_provenance"`
}

// PolicyBundleConfig selects the CEL policy bundle. When both Path and
// Inline are empty the built-in default bundle is used. Setting both is
// rejected at load time.
type PolicyBundleConfig struct {
	Path   string `yaml:"path"`
	Inline string `yaml:"inline"`
}

type AuditConfig struct {
	Driver string `yaml:"driver"`
	DSN    string `yaml:"dsn"`
	Path   string `yaml:"path"`

	// Async wraps the underlying recorder in a bounded-queue async writer
	// so the request path never blocks on audit IO. Drops on overflow are
	// surfaced as vouch_audit_dropped_total.
	Async           bool `yaml:"async"`
	QueueSize       int  `yaml:"queue_size"`
	BatchSize       int  `yaml:"batch_size"`
	FlushIntervalMs int  `yaml:"flush_interval_ms"`

	// Postgres connection pool sizing (only meaningful when
	// Driver=="postgres").
	MaxOpenConns       int `yaml:"max_open_conns"`
	MaxIdleConns       int `yaml:"max_idle_conns"`
	ConnMaxIdleSeconds int `yaml:"conn_max_idle_seconds"`

	// RunMigrations applies embedded SQL migrations against DSN at
	// startup. Set to false if a separate Job runs them.
	RunMigrations bool `yaml:"run_migrations"`

	// RetentionDays caps how long audit_log rows are kept. A background
	// pruner deletes rows whose served_at is older than now() -
	// RetentionDays*24h on an hourly cadence. Zero (the default)
	// disables pruning entirely. Only effective when Driver=="postgres".
	RetentionDays int `yaml:"retention_days"`

	// ClientIdentityHeader names a request header that an upstream auth
	// proxy (oauth2-proxy, NGINX auth_request, Authelia, …) may set to
	// identify the requesting principal. When set AND the header is
	// present on the request, its value is recorded as the audit log's
	// client_identity. When unset, every entry is "anonymous" — vouch
	// is not the auth boundary. Common values: "X-Forwarded-User",
	// "X-Authenticated-User", "X-Remote-User".
	ClientIdentityHeader string `yaml:"client_identity_header"`
}

type CacheConfig struct {
	MetadataTTLSeconds int               `yaml:"metadata_ttl_seconds"`
	ObjectStore        ObjectStoreConfig `yaml:"object_store"`

	// HAMode asserts the deployment runs with replicaCount > 1 and the
	// cache backend must be shared across pods. When true, a pod-local
	// driver (filesystem / file:// / mem://) causes Validate to fail at
	// startup so the operator cannot silently split-brain the cache.
	HAMode bool `yaml:"ha_mode"`
}

// Validate rejects a CacheConfig that would silently split-brain across
// pods. Returns nil for all other combinations.
func (c CacheConfig) Validate() error {
	if !c.HAMode {
		return nil
	}
	if c.ObjectStore.URL != "" {
		switch {
		case strings.HasPrefix(c.ObjectStore.URL, "file://"),
			strings.HasPrefix(c.ObjectStore.URL, "mem://"):
			return fmt.Errorf("cache.ha_mode is true but cache.object_store.url=%q is pod-local; use s3://, gs://, or azblob://", c.ObjectStore.URL)
		}
		return nil
	}
	driver := c.ObjectStore.Driver
	if driver == "" || driver == "filesystem" {
		return fmt.Errorf("cache.ha_mode is true but cache.object_store.driver=%q is pod-local; set cache.object_store.url to an s3://, gs://, or azblob:// bucket", driver)
	}
	return nil
}

// IsPodLocal reports whether the cache backend is process-local (used by
// startup logging to warn operators who haven't asserted HA mode either
// way).
func (c CacheConfig) IsPodLocal() bool {
	if c.ObjectStore.URL != "" {
		return strings.HasPrefix(c.ObjectStore.URL, "file://") || strings.HasPrefix(c.ObjectStore.URL, "mem://")
	}
	return c.ObjectStore.Driver == "" || c.ObjectStore.Driver == "filesystem"
}

type ObjectStoreConfig struct {
	Driver string `yaml:"driver"`
	Root   string `yaml:"root"`
	URL    string `yaml:"url"`
}

// OTelConfig configures OpenTelemetry tracing. When Enabled is false the
// tracer provider is a no-op and Init returns a no-op shutdown.
type OTelConfig struct {
	Enabled      bool    `yaml:"enabled"`
	Endpoint     string  `yaml:"endpoint"`
	ServiceName  string  `yaml:"service_name"`
	SamplerRatio float64 `yaml:"sampler_ratio"`
	Insecure     bool    `yaml:"insecure"`
}

// TrustStateConfig configures the per-package best-trust-level store. When
// Driver is empty or "noop", trust downgrades are not enforced. When Driver
// is "postgres" and DSN is empty, AuditConfig.DSN is reused.
type TrustStateConfig struct {
	Driver string `yaml:"driver"`
	DSN    string `yaml:"dsn"`
}

func Default() Config {
	hideDeniedTrue := true
	return Config{
		Server: ServerConfig{
			ListenAddr: "127.0.0.1:8080",
			PublicURL:  "http://127.0.0.1:8080",
		},
		Ecosystems: map[string]EcosystemConfig{
			"npm": {
				Enabled:            true,
				Upstream:           "https://registry.npmjs.org/",
				PathPrefix:         "/npm/",
				HideDeniedVersions: &hideDeniedTrue,
			},
			"pypi": {
				Enabled:    false,
				Upstream:   "https://pypi.org/",
				PathPrefix: "/pypi/",
			},
			"go": {
				Enabled:    false,
				Upstream:   "https://proxy.golang.org/",
				PathPrefix: "/go/",
			},
		},
		Policy: PolicyConfig{
			CooldownDays:            7,
			AllowUnknownPublishTime: false,
		},
		Audit: AuditConfig{
			Driver:        "noop",
			RetentionDays: 0,
		},
		Cache: CacheConfig{
			MetadataTTLSeconds: 300,
			ObjectStore: ObjectStoreConfig{
				Driver: "filesystem",
				Root:   ".cache/objects",
			},
		},
		OTel: OTelConfig{
			Enabled:      false,
			Endpoint:     "localhost:4317",
			ServiceName:  "vouch",
			SamplerRatio: 1.0,
			Insecure:     true,
		},
		TrustState: TrustStateConfig{
			Driver: "noop",
		},
	}
}

func (c *Config) ApplyDefaults() {
	defaults := Default()
	if c.Server.ListenAddr == "" {
		c.Server.ListenAddr = defaults.Server.ListenAddr
	}
	if c.Server.PublicURL == "" {
		c.Server.PublicURL = publicURLFromListenAddr(c.Server.ListenAddr)
	}
	if c.Ecosystems == nil {
		c.Ecosystems = defaults.Ecosystems
	}
	for name, ecosystem := range c.Ecosystems {
		if ecosystem.Upstream == "" {
			if defaultEcosystem, ok := defaults.Ecosystems[name]; ok {
				ecosystem.Upstream = defaultEcosystem.Upstream
			}
		}
		if ecosystem.PathPrefix == "" {
			if defaultEcosystem, ok := defaults.Ecosystems[name]; ok {
				ecosystem.PathPrefix = defaultEcosystem.PathPrefix
			}
		}
		if name == "npm" && ecosystem.HideDeniedVersions == nil {
			hideDeniedTrue := true
			ecosystem.HideDeniedVersions = &hideDeniedTrue
		}
		c.Ecosystems[name] = ecosystem
	}
	if c.Policy.CooldownDays == 0 {
		c.Policy.CooldownDays = defaults.Policy.CooldownDays
	}
	if c.Audit.Driver == "" {
		c.Audit.Driver = defaults.Audit.Driver
	}
	if c.Cache.MetadataTTLSeconds == 0 {
		c.Cache.MetadataTTLSeconds = defaults.Cache.MetadataTTLSeconds
	}
	if c.Cache.ObjectStore.Driver == "" {
		c.Cache.ObjectStore.Driver = defaults.Cache.ObjectStore.Driver
	}
	if c.Cache.ObjectStore.Root == "" {
		c.Cache.ObjectStore.Root = defaults.Cache.ObjectStore.Root
	}
	if c.OTel.Endpoint == "" {
		c.OTel.Endpoint = defaults.OTel.Endpoint
	}
	if c.OTel.ServiceName == "" {
		c.OTel.ServiceName = defaults.OTel.ServiceName
	}
	if c.OTel.SamplerRatio == 0 {
		c.OTel.SamplerRatio = defaults.OTel.SamplerRatio
	}
	if c.TrustState.Driver == "" {
		c.TrustState.Driver = defaults.TrustState.Driver
	}
	if c.TrustState.Driver == "postgres" && c.TrustState.DSN == "" {
		c.TrustState.DSN = c.Audit.DSN
	}
}

func publicURLFromListenAddr(listenAddr string) string {
	if listenAddr == "" {
		listenAddr = Default().Server.ListenAddr
	}
	host, port, err := net.SplitHostPort(listenAddr)
	if err == nil {
		if host == "" {
			host = "127.0.0.1"
		}
		return "http://" + net.JoinHostPort(host, port)
	}
	return "http://" + strings.TrimRight(listenAddr, "/")
}

func (c Config) CooldownDuration() time.Duration {
	return time.Duration(c.Policy.CooldownDays) * 24 * time.Hour
}

// HideDeniedVersionsEnabled reports whether the ecosystem is configured to
// strip policy-denied versions from metadata responses. Returns true when
// unset (the safer default).
func (e EcosystemConfig) HideDeniedVersionsEnabled() bool {
	if e.HideDeniedVersions == nil {
		return true
	}
	return *e.HideDeniedVersions
}
