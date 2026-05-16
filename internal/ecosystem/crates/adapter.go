package crates

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"golang.org/x/sync/singleflight"

	"github.com/timreynolds/vouch/internal/core"
	"github.com/timreynolds/vouch/internal/ecosystem"
)

const (
	DefaultPathPrefix = "/crates/"

	// indexPrefix is the proxy-side path segment under which the sparse index
	// is exposed (e.g. /crates/index/se/rd/serde).
	indexPrefix = "index/"
	// blobPrefix is the proxy-side path segment under which .crate artifacts
	// are exposed (e.g. /crates/blobs/serde/serde-1.0.0.crate). We avoid the
	// upstream "crates/crates/..." double-prefix because it parses awkwardly.
	blobPrefix = "blobs/"

	// configJSONFilename is the sparse-index discovery document cargo fetches
	// before any per-crate request. Its `dl` field tells cargo where to GET
	// .crate files; we must rewrite it to point at this proxy or cargo will
	// bypass us and download artifacts directly from static.crates.io.
	configJSONFilename = "config.json"

	// staticBlobBase is the absolute upstream blob host. The configured
	// ecosystem upstream is index.crates.io; the upstream client is allowed to
	// dial static.crates.io as an absolute URL (see upstream.Client).
	staticBlobBase = "https://static.crates.io/crates/"
)

// Adapter implements ecosystem.Adapter for crates.io using the sparse-index
// protocol. The proxy exposes two URL shapes under pathPrefix:
//
//	<prefix>index/<routed-path>      — JSONL sparse-index file for a crate
//	<prefix>blobs/<name>/<file>.crate — .crate artifact for a name@version
//
// The upstream is configured as https://index.crates.io. Blob requests are
// dispatched via an absolute URL to static.crates.io which upstream.Client
// permits when the base host is index.crates.io.
type Adapter struct {
	pathPrefix string

	// apiBase is the root of the crates.io v1 API used by LookupPublishTime.
	// Empty means the production default. Overridable for tests.
	apiBase string

	httpOnce         sync.Once
	httpClient       *http.Client
	publishTimeCache sync.Map
	publishTimeSF    singleflight.Group
}

func NewAdapter(pathPrefix string) *Adapter {
	if pathPrefix == "" {
		pathPrefix = DefaultPathPrefix
	}
	if !strings.HasSuffix(pathPrefix, "/") {
		pathPrefix += "/"
	}
	return &Adapter{pathPrefix: pathPrefix}
}

// newAdapterWithAPI builds an Adapter with a custom apiBase. Used by tests to
// point LookupPublishTime at an httptest server.
func newAdapterWithAPI(pathPrefix, apiBase string) *Adapter {
	a := NewAdapter(pathPrefix)
	a.apiBase = apiBase
	return a
}

func (a *Adapter) Name() string {
	return "crates"
}

func (a *Adapter) ParseRequest(r *http.Request) (*core.PackageRequest, error) {
	requestPath := r.URL.Path
	if !strings.HasPrefix(requestPath, a.pathPrefix) {
		return nil, nil
	}

	tail := strings.TrimLeft(strings.TrimPrefix(requestPath, a.pathPrefix), "/")
	if tail == "" {
		// Bare /crates/ — cargo fetches /config.json, /<n1>/<n2>/<name>,
		// or /blobs/<name>/<file>.crate; the prefix root is not part of
		// the sparse-index protocol. Reject so the proxy returns 404.
		return nil, nil
	}

	if tail == configJSONFilename {
		// The sparse-index discovery document. Classified as metadata so
		// RewriteMetadata gets a chance to retarget the `dl` field at the
		// proxy's blob route.
		return &core.PackageRequest{
			Ecosystem:   a.Name(),
			Kind:        core.RequestKindMetadata,
			Method:      r.Method,
			Path:        requestPath,
			OriginalURL: r.URL.String(),
		}, nil
	}

	if rest, ok := strings.CutPrefix(tail, indexPrefix); ok {
		rest = strings.Trim(rest, "/")
		if rest == "" {
			return nil, fmt.Errorf("invalid crates.io index path %q", requestPath)
		}
		// Legacy /crates/index/config.json — cargo configurations that
		// point at `sparse+http://.../crates/index/` (the shape vouch's
		// own test comment used to recommend) fetch config.json at the
		// base. Route it through the same handler as /crates/config.json
		// so back-compat works end-to-end instead of returning the
		// misleading "invalid crates.io name \"config.json\"" 400.
		if rest == configJSONFilename {
			return &core.PackageRequest{
				Ecosystem:   a.Name(),
				Kind:        core.RequestKindMetadata,
				Method:      r.Method,
				Path:        requestPath,
				OriginalURL: r.URL.String(),
			}, nil
		}
		// Routed sparse-index path; the crate name is the last segment.
		segments := strings.Split(rest, "/")
		name := strings.ToLower(segments[len(segments)-1])
		if err := validateCrateName(name); err != nil {
			return nil, err
		}
		return &core.PackageRequest{
			Ecosystem:   a.Name(),
			Name:        name,
			Kind:        core.RequestKindMetadata,
			Method:      r.Method,
			Path:        requestPath,
			OriginalURL: r.URL.String(),
		}, nil
	}

	if rest, ok := strings.CutPrefix(tail, blobPrefix); ok {
		rest = strings.Trim(rest, "/")
		segments := strings.Split(rest, "/")
		if len(segments) != 2 {
			return nil, fmt.Errorf("invalid crates.io blob path %q", requestPath)
		}
		name := strings.ToLower(segments[0])
		if err := validateCrateName(name); err != nil {
			return nil, err
		}
		version, err := parseBlobFilename(name, segments[1])
		if err != nil {
			return nil, err
		}
		return &core.PackageRequest{
			Ecosystem:   a.Name(),
			Name:        name,
			Version:     version,
			Kind:        core.RequestKindBlob,
			Method:      r.Method,
			Path:        requestPath,
			OriginalURL: r.URL.String(),
		}, nil
	}

	// Cargo's sparse-index protocol fetches routed paths directly off the
	// registry base (e.g. /<2>/<2>/<crate>). Accept that shape so cargo
	// can use the proxy with `index = "sparse+http://.../crates/"` — the
	// only configuration shape the canonical protocol allows.
	if name, ok := parseSparseRoute(tail); ok {
		return &core.PackageRequest{
			Ecosystem:   a.Name(),
			Name:        name,
			Kind:        core.RequestKindMetadata,
			Method:      r.Method,
			Path:        requestPath,
			OriginalURL: r.URL.String(),
		}, nil
	}

	// Path doesn't match the sparse-index URL shapes (config.json,
	// <routed>/<name>, index/<routed>/<name>, blobs/<name>/<file>.crate).
	// Reject so the proxy returns 404 instead of forwarding upstream's HTML.
	return nil, nil
}

// parseSparseRoute reports whether tail is a routed sparse-index path
// (the shape cargo issues against the registry base, e.g. "se/rd/serde",
// "3/r/rng", "2/ab", "1/a") and returns the crate name. The route MUST
// match the canonical form IndexPath would produce for the trailing
// crate name — that locks the parser to cargo's actual protocol and
// prevents arbitrary 2/3-segment paths from being treated as crate
// requests.
func parseSparseRoute(tail string) (string, bool) {
	lower := strings.ToLower(tail)
	segs := strings.Split(lower, "/")
	if len(segs) < 2 || len(segs) > 3 {
		return "", false
	}
	name := segs[len(segs)-1]
	if err := validateCrateName(name); err != nil {
		return "", false
	}
	if IndexPath(name) != lower {
		return "", false
	}
	return name, true
}

func (a *Adapter) UpstreamPath(req core.PackageRequest) (string, error) {
	switch req.Kind {
	case core.RequestKindMetadata:
		if a.isConfigJSONRequest(req) {
			return configJSONFilename, nil
		}
		if req.Name == "" {
			return "", fmt.Errorf("crates.io metadata request missing name")
		}
		return IndexPath(req.Name), nil
	case core.RequestKindBlob:
		if req.Name == "" || req.Version == "" {
			return "", fmt.Errorf("crates.io blob request missing name or version")
		}
		// Absolute URL — upstream.Client allows static.crates.io when the
		// configured base is index.crates.io.
		return staticBlobBase + req.Name + "/" + req.Name + "-" + req.Version + ".crate", nil
	default:
		return strings.TrimLeft(strings.TrimPrefix(req.Path, a.pathPrefix), "/"), nil
	}
}

func (a *Adapter) MetadataRequest(req core.PackageRequest) (*core.PackageRequest, error) {
	if req.Kind != core.RequestKindBlob || req.Name == "" || req.Version == "" {
		return nil, nil
	}
	metadataProxyPath := a.pathPrefix + indexPrefix + IndexPath(req.Name)
	return &core.PackageRequest{
		Ecosystem:   a.Name(),
		Name:        req.Name,
		Kind:        core.RequestKindMetadata,
		Method:      http.MethodGet,
		Path:        metadataProxyPath,
		OriginalURL: metadataProxyPath,
	}, nil
}

func (a *Adapter) DistributionMetadata(metadataBody []byte, req core.PackageRequest) (ecosystem.DistributionMetadata, error) {
	return DistributionForVersion(metadataBody, req)
}

func (a *Adapter) RewriteMetadata(artifact *core.Artifact, publicBaseURL string) error {
	if artifact.Request.Kind != core.RequestKindMetadata {
		return nil
	}
	if a.isConfigJSONRequest(artifact.Request) {
		return a.rewriteConfigJSON(artifact, publicBaseURL)
	}
	// The per-crate sparse-index body contains no URLs to rewrite — cargo
	// resolves .crate downloads via the `dl` field served from config.json
	// (rewritten above). We only normalise the response headers here.
	artifact.Headers.Del("Content-Length")
	artifact.Headers.Del("Etag")
	artifact.Headers.Del("Content-Encoding")
	artifact.ContentType = "text/plain; charset=utf-8"
	return nil
}

// isConfigJSONRequest reports whether req refers to the sparse-index
// discovery document at <pathPrefix>config.json — either the canonical
// /crates/config.json shape or the legacy /crates/index/config.json
// form for cargo configurations pointing at the /index/ base.
func (a *Adapter) isConfigJSONRequest(req core.PackageRequest) bool {
	tail := strings.TrimLeft(strings.TrimPrefix(req.Path, a.pathPrefix), "/")
	return tail == configJSONFilename || tail == indexPrefix+configJSONFilename
}

// rewriteConfigJSON parses the upstream sparse-index config.json and replaces
// its `dl` field with a template that points at this proxy's blob route. It
// preserves every other field (notably `api`) so unknown future keys pass
// through unchanged. The rewrite is idempotent — if `dl` already targets the
// proxy, the body is left untouched.
func (a *Adapter) rewriteConfigJSON(artifact *core.Artifact, publicBaseURL string) error {
	body, err := artifact.BodyBytes()
	if err != nil {
		return fmt.Errorf("read crates.io config.json body: %w", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return fmt.Errorf("parse crates.io config.json: %w", err)
	}
	target := a.proxyDLTemplate(publicBaseURL)
	if existing, ok := raw["dl"].(string); !ok || existing != target {
		raw["dl"] = target
	}
	rewritten, err := json.Marshal(raw)
	if err != nil {
		return fmt.Errorf("encode crates.io config.json: %w", err)
	}
	artifact.Body = rewritten
	artifact.BodyFile = nil
	artifact.SizeBytes = int64(len(rewritten))
	artifact.Headers.Del("Content-Length")
	artifact.Headers.Del("Etag")
	artifact.Headers.Del("Content-Encoding")
	artifact.ContentType = "application/json"
	return nil
}

// proxyDLTemplate returns the cargo `dl` template that points at this proxy's
// blob route. Cargo substitutes {crate} and {version} when constructing
// download URLs. The template MUST match the shape served by the adapter's
// blob handler (see blobPrefix and ParseRequest).
func (a *Adapter) proxyDLTemplate(publicBaseURL string) string {
	base := strings.TrimRight(publicBaseURL, "/")
	prefix := strings.Trim(a.pathPrefix, "/")
	return base + "/" + prefix + "/" + strings.TrimRight(blobPrefix, "/") +
		"/{crate}/{crate}-{version}.crate"
}

func (a *Adapter) SerializeResponse(w http.ResponseWriter, r *http.Request, artifact *core.Artifact) error {
	for name, values := range artifact.Headers {
		if shouldForwardHeader(name) {
			for _, value := range values {
				w.Header().Add(name, value)
			}
		}
	}
	if artifact.ContentType != "" {
		w.Header().Set("Content-Type", artifact.ContentType)
	}

	status := artifact.StatusCode
	if status == 0 {
		status = http.StatusOK
	}
	if status < 200 || status >= 300 {
		w.Header().Set("Content-Length", fmt.Sprintf("%d", artifact.BodySize()))
		w.WriteHeader(status)
		if r != nil && r.Method == http.MethodHead {
			return nil
		}
		_, err := artifact.WriteBodyTo(w)
		return err
	}
	return core.ServeArtifactBody(w, r, artifact)
}

func (a *Adapter) SerializeError(w http.ResponseWriter, _ *core.PackageRequest, status int, reason string) error {
	// cargo treats sparse-index non-2xx responses as fatal; the body format
	// does not matter, so we use plain text with the reason inline.
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, err := fmt.Fprintln(w, reason)
	return err
}

func parseBlobFilename(name, filename string) (string, error) {
	rest, ok := strings.CutSuffix(filename, ".crate")
	if !ok {
		return "", fmt.Errorf("crates.io blob filename %q missing .crate suffix", filename)
	}
	version, ok := strings.CutPrefix(rest, name+"-")
	if !ok || version == "" {
		return "", fmt.Errorf("crates.io blob filename %q does not match crate %q", filename, name)
	}
	if err := validateCrateVersion(version); err != nil {
		return "", err
	}
	return version, nil
}

// validateCrateVersion rejects versions containing control characters,
// path separators, or whitespace. Cargo only publishes SemVer-shaped
// versions (digits, dots, hyphens, plus, ASCII alphanumerics, and a
// handful of build-metadata punctuation); anything outside that set is
// either malformed input or an attempt to slip a NUL/LF/CR past the
// adapter and into the upstream HTTP path or the policy gate (which
// would otherwise echo the confusing "publish time unknown" 403 for
// what's clearly a 400).
func validateCrateVersion(v string) error {
	if v == "" {
		return fmt.Errorf("crates.io version is empty")
	}
	for _, r := range v {
		switch {
		case r >= '0' && r <= '9':
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r == '.' || r == '-' || r == '_' || r == '+':
		default:
			return fmt.Errorf("crates.io version %q contains invalid character", v)
		}
	}
	return nil
}

func validateCrateName(name string) error {
	if name == "" {
		return fmt.Errorf("invalid crates.io name %q", name)
	}
	// crates.io caps names at 64 chars per their registry spec. Reject
	// longer inputs at parse time so a 4 KB name doesn't waste a 502-bound
	// upstream call. (Real crate names rarely exceed 30 chars.)
	if len(name) > 64 {
		return fmt.Errorf("invalid crates.io name (length %d > 64)", len(name))
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= '0' && r <= '9':
		case r == '-' || r == '_':
		default:
			return fmt.Errorf("invalid crates.io name %q", name)
		}
	}
	return nil
}

func shouldForwardHeader(name string) bool {
	switch strings.ToLower(name) {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", "content-length", "content-encoding",
		// Vouch sets X-Content-Type-Options itself in the top-level
		// nosniff middleware; forwarding the upstream value would
		// double up because SerializeResponse uses Header().Add.
		"x-content-type-options",
		// Vouch is not an authenticated registry; never forward
		// upstream Set-Cookie to clients. Stripped by upstream/client.go
		// at fetch time too — this is defence in depth.
		"set-cookie":
		return false
	default:
		return true
	}
}

var ErrMalformedMetadata = errors.New("malformed crates.io metadata")
