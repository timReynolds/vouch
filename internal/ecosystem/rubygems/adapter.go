package rubygems

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"

	"golang.org/x/sync/singleflight"

	"github.com/timreynolds/vouch/internal/core"
	"github.com/timreynolds/vouch/internal/ecosystem"
)

const DefaultPathPrefix = "/rubygems/"

type Adapter struct {
	pathPrefix string

	// apiBase is the root of the rubygems.org v1 API used by LookupPublishTime.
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
	return "rubygems"
}

func (a *Adapter) ParseRequest(r *http.Request) (*core.PackageRequest, error) {
	requestPath := r.URL.Path
	if !strings.HasPrefix(requestPath, a.pathPrefix) {
		return nil, nil
	}

	tail := strings.TrimLeft(strings.TrimPrefix(requestPath, a.pathPrefix), "/")
	base := &core.PackageRequest{
		Ecosystem:   a.Name(),
		Method:      r.Method,
		Path:        requestPath,
		OriginalURL: r.URL.String(),
	}

	switch {
	case tail == "":
		// Bare /rubygems/ — not a RubyGems index path. Reject so the
		// proxy returns 404 instead of forwarding upstream's HTML
		// home page.
		return nil, nil

	case tail == "versions", tail == "names",
		tail == "latest_specs.4.8.gz",
		tail == "prerelease_specs.4.8.gz",
		tail == "specs.4.8.gz":
		// Compact-index manifests and legacy Marshal specs indexes —
		// classified as metadata so the proxy fetches them through
		// the normal metadata path.
		base.Kind = core.RequestKindMetadata
		return base, nil

	case strings.HasPrefix(tail, "info/"):
		name := strings.TrimPrefix(tail, "info/")
		if name == "" || strings.Contains(name, "/") {
			return nil, nil
		}
		if err := validateGemName(name); err != nil {
			return nil, err
		}
		base.Kind = core.RequestKindMetadata
		base.Name = name
		return base, nil

	case strings.HasPrefix(tail, "gems/"):
		filename := strings.TrimPrefix(tail, "gems/")
		if strings.Contains(filename, "/") || !strings.HasSuffix(filename, ".gem") {
			return nil, nil
		}
		name, version, ok := splitGemFilename(filename)
		if !ok {
			return nil, fmt.Errorf("invalid RubyGems gem filename %q", filename)
		}
		if err := validateGemName(name); err != nil {
			return nil, err
		}
		base.Kind = core.RequestKindBlob
		base.Name = name
		base.Version = version
		return base, nil

	case strings.HasPrefix(tail, "quick/Marshal.4.8/"):
		// Legacy gemspec.rz passthrough used by older bundler clients.
		base.Kind = core.RequestKindOther
		return base, nil

	default:
		// Any other path is not part of the RubyGems index protocol.
		// Reject so the proxy returns 404 instead of forwarding to
		// upstream.
		return nil, nil
	}
}

func (a *Adapter) UpstreamPath(req core.PackageRequest) (string, error) {
	return strings.TrimLeft(strings.TrimPrefix(req.Path, a.pathPrefix), "/"), nil
}

func (a *Adapter) MetadataRequest(req core.PackageRequest) (*core.PackageRequest, error) {
	if req.Kind != core.RequestKindBlob || req.Name == "" {
		return nil, nil
	}
	metadataPath := a.pathPrefix + "info/" + req.Name
	return &core.PackageRequest{
		Ecosystem:   a.Name(),
		Name:        req.Name,
		Kind:        core.RequestKindMetadata,
		Method:      http.MethodGet,
		Path:        metadataPath,
		OriginalURL: metadataPath,
	}, nil
}

func (a *Adapter) DistributionMetadata(metadataBody []byte, req core.PackageRequest) (ecosystem.DistributionMetadata, error) {
	if req.Kind != core.RequestKindBlob || req.Version == "" {
		return ecosystem.DistributionMetadata{}, nil
	}
	info, err := ParseInfoVersion(metadataBody, req.Version)
	if err != nil {
		return ecosystem.DistributionMetadata{}, err
	}
	return ecosystem.DistributionMetadata{
		NativeDigest: "sha256:" + info.Checksum,
		Hash: ecosystem.HashExpectation{
			SHA256: info.Checksum,
		},
	}, nil
}

func (a *Adapter) RewriteMetadata(artifact *core.Artifact, _ string) error {
	if artifact.Request.Kind != core.RequestKindMetadata {
		return nil
	}
	// Compact-index responses already use relative paths under the same
	// pathPrefix, so the body needs no rewriting — only the response headers.
	artifact.Headers.Del("Content-Length")
	artifact.Headers.Del("Etag")
	artifact.Headers.Del("Content-Encoding")
	artifact.ContentType = "text/plain; charset=utf-8"
	return nil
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
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, err := fmt.Fprintln(w, reason)
	return err
}

// splitGemFilename parses `<name>-<version>.gem`. Gem names may themselves
// contain hyphens (e.g. `multi-word-gem-1.2.3.gem`), so the split is heuristic:
// match the greedy version-shaped suffix (digit followed by version characters,
// possibly including a platform tag) and treat everything before it as the
// name.
func splitGemFilename(filename string) (string, string, bool) {
	stem := strings.TrimSuffix(filename, ".gem")
	matches := gemVersionRE.FindStringSubmatchIndex(stem)
	if matches == nil {
		return "", "", false
	}
	versionStart := matches[2]
	if versionStart <= 0 || stem[versionStart-1] != '-' {
		return "", "", false
	}
	name := stem[:versionStart-1]
	version := stem[versionStart:]
	if name == "" || version == "" {
		return "", "", false
	}
	return name, version, true
}

// gemVersionRE matches a trailing RubyGems version (and optional platform
// suffix) anchored at end-of-string. The version itself starts with a digit and
// is composed of digits, dots, hyphens, and ASCII alphanumerics (e.g.
// `1.2.3`, `1.2.3.pre1`, `0.9.0.beta-x86_64-linux`).
var gemVersionRE = regexp.MustCompile(`-(\d[0-9A-Za-z._\-]*)$`)

// validateGemName rejects names that aren't plausible RubyGems gems:
// empty, longer than 100 chars (RubyGems enforces this limit), or
// containing control characters. Control bytes used to surface as a
// 502 (net/http refuses URLs containing NUL); a 4 KB name slipped
// through to upstream where index.rubygems.org happened to handle it
// gracefully, but rejecting at parse time saves the round-trip.
func validateGemName(name string) error {
	if name == "" {
		return fmt.Errorf("invalid RubyGems name %q", name)
	}
	if len(name) > 100 {
		return fmt.Errorf("invalid RubyGems name (length %d > 100)", len(name))
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("invalid RubyGems name %q (control character)", name)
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

var ErrMalformedMetadata = errors.New("malformed RubyGems metadata")
