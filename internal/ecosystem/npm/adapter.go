package npm

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/timreynolds/vouch/internal/core"
	"github.com/timreynolds/vouch/internal/ecosystem"
)

const DefaultPathPrefix = "/npm/"

type Adapter struct {
	pathPrefix string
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

func (a *Adapter) Name() string {
	return "npm"
}

func (a *Adapter) UpstreamPath(req core.PackageRequest) (string, error) {
	if req.Kind == core.RequestKindMetadata {
		return MetadataPath(req.Name), nil
	}
	return UpstreamPathFromProxyPath(req.Path, a.pathPrefix), nil
}

func (a *Adapter) MetadataRequest(req core.PackageRequest) (*core.PackageRequest, error) {
	if req.Kind != core.RequestKindBlob || req.Name == "" || req.Version == "" {
		return nil, nil
	}
	metadataPath := a.pathPrefix + MetadataPath(req.Name)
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
	publishedAt, err := PublishTime(metadataBody, req.Version)
	if err != nil {
		return ecosystem.DistributionMetadata{}, err
	}
	dist, err := DistForVersion(metadataBody, req.Version)
	if err != nil {
		return ecosystem.DistributionMetadata{}, err
	}
	metadata := ecosystem.DistributionMetadata{
		PublishedAt:  publishedAt,
		NativeDigest: nativeDigest(dist),
		Hash: ecosystem.HashExpectation{
			Integrity: dist.Integrity,
			Shasum:    dist.Shasum,
		},
	}
	return metadata, nil
}

func (a *Adapter) RewriteMetadata(artifact *core.Artifact, publicBaseURL string) error {
	if artifact.Request.Kind != core.RequestKindMetadata {
		return nil
	}
	rewritten, err := RewriteMetadataTarballURLs(artifact.Body, publicBaseURL, a.pathPrefix)
	if err != nil {
		return err
	}
	artifact.Body = rewritten
	artifact.SizeBytes = int64(len(rewritten))
	artifact.Headers.Del("Content-Length")
	artifact.Headers.Del("Etag")
	artifact.Headers.Del("Content-Encoding")
	artifact.ContentType = "application/json"
	return nil
}

func (a *Adapter) ParseRequest(r *http.Request) (*core.PackageRequest, error) {
	requestPath := r.URL.Path
	if !strings.HasPrefix(requestPath, a.pathPrefix) {
		return nil, nil
	}

	tail := strings.TrimPrefix(requestPath, a.pathPrefix)
	tail = strings.TrimLeft(tail, "/")
	if tail == "" {
		// Bare prefix (/npm/, /npm) is not part of the npm registry
		// protocol — clients fetch /<pkg> for packuments and
		// /<pkg>/-/<file>.tgz for tarballs. Reject so the proxy
		// returns 404 instead of forwarding to upstream.
		return nil, nil
	}

	namePart := tail
	kind := core.RequestKindMetadata
	version := ""
	if before, after, ok := strings.Cut(tail, "/-/"); ok {
		namePart = before
		kind = core.RequestKindBlob
		decodedName, err := decodePackageName(namePart)
		if err != nil {
			return nil, err
		}
		version = parseTarballVersion(decodedName, after)
	}

	name, err := decodePackageName(namePart)
	if err != nil {
		return nil, err
	}
	if err := validatePackageName(name); err != nil {
		return nil, err
	}

	return &core.PackageRequest{
		Ecosystem:   a.Name(),
		Name:        name,
		Version:     version,
		Kind:        kind,
		Method:      r.Method,
		Path:        requestPath,
		OriginalURL: r.URL.String(),
	}, nil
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
	// For non-2xx upstream responses, preserve the legacy verbatim path:
	// write the status, then the body (HEAD already suppressed).
	// http.ServeContent always writes 200/206/304 and would mask error
	// status codes the proxy is forwarding.
	if status < 200 || status >= 300 {
		w.Header().Set("Content-Length", fmt.Sprintf("%d", artifact.BodySize()))
		w.WriteHeader(status)
		if r != nil && r.Method == http.MethodHead {
			return nil
		}
		_, err := artifact.WriteBodyTo(w)
		return err
	}
	// 2xx path: hand off to http.ServeContent for conditional / Range / HEAD.
	return core.ServeArtifactBody(w, r, artifact)
}

func (a *Adapter) SerializeError(w http.ResponseWriter, _ *core.PackageRequest, status int, reason string) error {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	return json.NewEncoder(w).Encode(map[string]string{
		"error":  reason,
		"reason": reason,
	})
}

func UpstreamPathFromProxyPath(proxyPath, pathPrefix string) string {
	if pathPrefix == "" {
		pathPrefix = DefaultPathPrefix
	}
	return strings.TrimLeft(strings.TrimPrefix(proxyPath, pathPrefix), "/")
}

func MetadataPath(packageName string) string {
	escaped := url.PathEscape(packageName)
	escaped = strings.ReplaceAll(escaped, "%40", "@")
	return escaped
}

func decodePackageName(value string) (string, error) {
	decoded, err := url.PathUnescape(value)
	if err != nil {
		return "", fmt.Errorf("decode npm package name: %w", err)
	}
	return strings.Trim(decoded, "/"), nil
}

func validatePackageName(name string) error {
	if name == "" || name == "-" || strings.Contains(name, " ") {
		return fmt.Errorf("invalid npm package name %q", name)
	}
	// npm names are capped at 214 characters per the validate-npm-package-name
	// spec. Reject anything longer so a 4 KB name doesn't waste a 502-bound
	// upstream call.
	if len(name) > 214 {
		return fmt.Errorf("invalid npm package name (length %d > 214)", len(name))
	}
	// Reject control characters early so they never reach the upstream
	// HTTP client. %00 would otherwise cause a transport error inside
	// net/http and surface to clients as a 502; %0a / %0d / etc. would
	// silently embed a newline in the upstream path. None of these are
	// valid in real npm names.
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("invalid npm package name %q (control character)", name)
		}
	}
	if strings.HasPrefix(name, "@") {
		// Scoped: must be exactly @scope/name, no further slashes.
		parts := strings.Split(name, "/")
		if len(parts) != 2 || parts[0] == "@" || parts[1] == "" {
			return fmt.Errorf("invalid scoped npm package name %q", name)
		}
		return nil
	}
	// Non-scoped names must not contain "/" — npm names are flat
	// identifiers and a slash here means the adapter accidentally
	// parsed a non-registry path (e.g. /npm/foo/random/path), which
	// would otherwise leak to upstream.
	if strings.Contains(name, "/") {
		return fmt.Errorf("invalid npm package name %q (unscoped names must not contain /)", name)
	}
	return nil
}

func parseTarballVersion(packageName, tarballPath string) string {
	file := path.Base(tarballPath)
	// npm tarballs are always .tgz; reject any other extension so paths
	// like /npm/lodash/-/lodash-4.17.21.tar.gz don't slip through with a
	// nonsense version of "4.17.21.tar.gz" and then trip the cooldown
	// gate with a confusing "publish time unknown" 403.
	if !strings.HasSuffix(file, ".tgz") {
		return ""
	}
	file = strings.TrimSuffix(file, ".tgz")
	baseName := packageName
	if strings.HasPrefix(packageName, "@") {
		_, baseName, _ = strings.Cut(packageName, "/")
	}
	prefix := baseName + "-"
	if strings.HasPrefix(file, prefix) {
		candidate := strings.TrimPrefix(file, prefix)
		if isPlausibleTarballVersion(candidate) {
			return candidate
		}
		return ""
	}

	match := semverInTarball.FindStringSubmatch(file)
	if len(match) == 2 {
		return match[1]
	}
	return ""
}

// isPlausibleTarballVersion reports whether s looks like a version the
// upstream registry might actually have published. The packument lookup
// would fail for nonsense anyway, but rejecting it here means the proxy
// returns 404 "version not found" instead of the misleading 403
// "publish time unknown" the policy gate would otherwise emit.
//
// Real npm versions are semver (or semver-ish: digit.digit.digit
// optionally followed by a prerelease/build suffix). A bare alphabetic
// string like "malicious" or a string with no digits is clearly not.
//
// Also rejects any control character (< 0x20 or 0x7f). Without this a
// NUL in the version segment would parse cleanly, slip through to the
// policy gate, and emit 403 "publish time unknown" instead of the 400
// the input deserves.
func isPlausibleTarballVersion(s string) bool {
	if s == "" {
		return false
	}
	// Must contain at least one digit and at least one "." and no
	// control characters.
	hasDigit := false
	hasDot := false
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
		if r >= '0' && r <= '9' {
			hasDigit = true
		}
		if r == '.' {
			hasDot = true
		}
	}
	return hasDigit && hasDot
}

func nativeDigest(dist DistInfo) string {
	if dist.Integrity != "" {
		return dist.Integrity
	}
	return dist.Shasum
}

var semverInTarball = regexp.MustCompile(`-(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9_.-]+)?)$`)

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

var ErrMalformedMetadata = errors.New("malformed npm metadata")
