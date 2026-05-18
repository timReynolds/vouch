package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/timreynolds/vouch/internal/audit"
	cachepkg "github.com/timreynolds/vouch/internal/cache"
	"github.com/timreynolds/vouch/internal/config"
	"github.com/timreynolds/vouch/internal/ecosystem"
	"github.com/timreynolds/vouch/internal/ecosystem/crates"
	"github.com/timreynolds/vouch/internal/ecosystem/gomod"
	"github.com/timreynolds/vouch/internal/ecosystem/maven"
	"github.com/timreynolds/vouch/internal/ecosystem/npm"
	"github.com/timreynolds/vouch/internal/ecosystem/pypi"
	"github.com/timreynolds/vouch/internal/ecosystem/rubygems"
	metricspkg "github.com/timreynolds/vouch/internal/metrics"
	"github.com/timreynolds/vouch/internal/policy"
	celpkg "github.com/timreynolds/vouch/internal/policy/cel"
	"github.com/timreynolds/vouch/internal/truststate"
	"github.com/timreynolds/vouch/internal/upstream"
	"github.com/timreynolds/vouch/internal/verify"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
)

func New(cfg config.Config, recorder audit.Recorder, trustStore truststate.Store, appMetrics *metricspkg.Metrics, readiness *Readiness, logger *slog.Logger) (http.Handler, error) {
	mux := http.NewServeMux()
	if appMetrics == nil {
		var err error
		appMetrics, err = metricspkg.New(nil)
		if err != nil {
			return nil, err
		}
	}
	mux.Handle("/metrics", getOnly(appMetrics.Handler()))
	livez := func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	}
	mux.Handle("/livez", getOnly(http.HandlerFunc(livez)))
	mux.Handle("/healthz", getOnly(http.HandlerFunc(livez))) // back-compat alias
	mux.Handle("/version", getOnly(http.HandlerFunc(versionHandler)))
	if readiness != nil {
		if hc, ok := recorder.(HealthChecker); ok {
			readiness.Register("audit", hc.HealthCheck)
		}
		if trustStore != nil {
			if hc, ok := trustStore.(HealthChecker); ok {
				readiness.Register("trust_state", hc.HealthCheck)
			}
		}
		mux.Handle("/readyz", getOnly(readiness.Handler()))
	}

	evaluator, err := newPolicyEvaluator(cfg.Policy.Bundle)
	if err != nil {
		return nil, err
	}
	engine := policy.NewEngine(policy.EngineConfig{
		CooldownDays:            cfg.Policy.CooldownDays,
		AllowUnknownPublishTime: cfg.Policy.AllowUnknownPublishTime,
		Capabilities: policy.CapabilityFlags{
			RequireProvenance:    cfg.Policy.Capabilities.RequireProvenance,
			ProvenanceEcosystems: provenanceEcosystems(cfg),
		},
	}, evaluator)
	cacheStore, err := newCacheStore(cfg.Cache)
	if err != nil {
		return nil, err
	}

	npmFilterCache := newNPMFilterCache(npmFilterCacheTTL, npmFilterCacheMaxItems)

	enabled := 0
	for name, ecosystemConfig := range cfg.Ecosystems {
		if !ecosystemConfig.Enabled {
			continue
		}
		adapter, err := newAdapter(name, ecosystemConfig.PathPrefix)
		if err != nil {
			return nil, err
		}
		upstreamClient, err := upstream.NewClient(ecosystemConfig.Upstream, nil)
		if err != nil {
			return nil, err
		}
		var provenanceVerifier verify.ProvenanceVerifier
		if cfg.Policy.Capabilities.RequireProvenance && verify.SupportsProvenance(name) {
			provenanceVerifier, err = verify.NewSigstoreProvenanceVerifier(name, ecosystemConfig.Upstream, nil)
			if err != nil {
				return nil, err
			}
		}
		var metadataFilter MetadataFilter
		if name == "npm" && ecosystemConfig.HideDeniedVersionsEnabled() {
			metadataFilter = newNPMMetadataFilter(engine, npmFilterCache)
		}
		proxy, err := NewProxy(ProxyConfig{
			Adapter:              adapter,
			Upstream:             upstreamClient,
			Policy:               engine,
			Audit:                recorder,
			Cache:                cacheStore,
			TrustState:           trustStore,
			Provenance:           provenanceVerifier,
			PathPrefix:           ecosystemConfig.PathPrefix,
			PublicURL:            cfg.Server.PublicURL,
			Logger:               logger,
			MetadataTTL:          time.Duration(cfg.Cache.MetadataTTLSeconds) * time.Second,
			Metrics:              appMetrics,
			MetadataFilter:       metadataFilter,
			ClientIdentityHeader: cfg.Audit.ClientIdentityHeader,
		})
		if err != nil {
			return nil, err
		}
		instrumented := otelhttp.NewHandler(
			proxy,
			"vouch.http",
			otelhttp.WithSpanNameFormatter(func(_ string, r *http.Request) string {
				return fmt.Sprintf("vouch.http %s %s", r.Method, ecosystemConfig.PathPrefix)
			}),
		)
		bounded := http.MaxBytesHandler(instrumented, cfg.Server.EffectiveMaxRequestBodyBytes())
		mux.Handle(pathPrefix(ecosystemConfig.PathPrefix), bounded)
		enabled++
	}

	if enabled == 0 {
		return nil, fmt.Errorf("no ecosystems enabled")
	}
	// Catch-all 404 for paths that don't match a registered status
	// endpoint or ecosystem prefix. Without this Go's mux serves its
	// default "404 page not found" plain-text body which (a) exposes
	// that the backend is a Go HTTP server and (b) is inconsistent
	// with the JSON / per-adapter formatted 404s the proxy emits for
	// known ecosystem paths.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		http.Error(w, "not a registry path\n", http.StatusNotFound)
	})
	return withNosniff(mux), nil
}

// withNosniff applies X-Content-Type-Options: nosniff to every response
// before delegating to the inner handler. Setting this at the top of
// the chain — rather than relying on each sub-handler (proxy, version,
// metrics, livez/readyz) to remember — keeps the defence-in-depth
// contract uniform: every byte vouch serves is marked nosniff. Sub-
// handlers that also Set the same header are harmless because Set
// is idempotent.
func withNosniff(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}

// getOnly restricts a handler to GET and HEAD. Without it the status
// endpoints (/metrics, /livez, /healthz, /readyz, /version) accepted
// arbitrary methods including POST and PUT — convention says these
// should be GET-only, and the proxy endpoints already enforce the
// same restriction. Emits the Allow header RFC 7231 §6.5.5 requires.
func getOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func provenanceEcosystems(cfg config.Config) map[string]bool {
	ecosystems := make(map[string]bool)
	for name, ecosystemConfig := range cfg.Ecosystems {
		if ecosystemConfig.Enabled && verify.SupportsProvenance(name) {
			ecosystems[name] = true
		}
	}
	return ecosystems
}

func newNPMMetadataFilter(engine *policy.Engine, cache *npmFilterCache) MetadataFilter {
	if cache == nil {
		cache = newNPMFilterCache(npmFilterCacheTTL, npmFilterCacheMaxItems)
	}
	return cache.asMetadataFilter(engine)
}

func newAdapter(name, prefix string) (ecosystem.Adapter, error) {
	switch name {
	case "npm":
		return npm.NewAdapter(prefix), nil
	case "pypi":
		return pypi.NewAdapter(prefix), nil
	case "maven":
		return maven.NewAdapter(prefix), nil
	case "rubygems":
		return rubygems.NewAdapter(prefix), nil
	case "crates":
		return crates.NewAdapter(prefix), nil
	case "go":
		return gomod.NewAdapter(prefix), nil
	default:
		return nil, fmt.Errorf("unsupported ecosystem %q", name)
	}
}

func pathPrefix(prefix string) string {
	if prefix == "" {
		return "/"
	}
	if !strings.HasSuffix(prefix, "/") {
		return prefix + "/"
	}
	return prefix
}

// newPolicyEvaluator picks a bundle source and compiles it. Path takes
// precedence over Inline; both empty falls back to the embedded default
// bundle. Setting both is a configuration error.
func newPolicyEvaluator(cfg config.PolicyBundleConfig) (*celpkg.Evaluator, error) {
	if cfg.Path != "" && cfg.Inline != "" {
		return nil, fmt.Errorf("policy.bundle: set either path or inline, not both")
	}
	var (
		bundle *celpkg.Bundle
		err    error
	)
	switch {
	case cfg.Path != "":
		bundle, err = celpkg.LoadBundle(cfg.Path)
	case cfg.Inline != "":
		bundle, err = celpkg.ParseBundle([]byte(cfg.Inline))
	default:
		bundle, err = celpkg.DefaultBundle()
	}
	if err != nil {
		return nil, err
	}
	return celpkg.New(bundle)
}

func newCacheStore(cfg config.CacheConfig) (cachepkg.Store, error) {
	if cfg.ObjectStore.URL != "" {
		return cachepkg.OpenBlobStore(context.Background(), cfg.ObjectStore.URL)
	}
	switch cfg.ObjectStore.Driver {
	case "", "filesystem":
		return cachepkg.NewFilesystemStore(cfg.ObjectStore.Root)
	case "noop", "none", "disabled":
		return nil, nil
	default:
		return nil, fmt.Errorf("unsupported cache object store driver %q", cfg.ObjectStore.Driver)
	}
}

// versionHandler reports vouch's build identity for ops visibility.
// Returns JSON with go runtime version + git revision + dirty flag,
// sourced from runtime/debug.BuildInfo (Go 1.18+ embeds VCS info
// automatically when building from a git tree).
func versionHandler(w http.ResponseWriter, _ *http.Request) {
	info := struct {
		Go       string `json:"go"`
		Revision string `json:"revision,omitempty"`
		Time     string `json:"time,omitempty"`
		Modified bool   `json:"modified,omitempty"`
	}{
		Go: runtime.Version(),
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				info.Revision = s.Value
			case "vcs.time":
				info.Time = s.Value
			case "vcs.modified":
				info.Modified = s.Value == "true"
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(info)
}
