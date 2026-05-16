package maven

import (
	"errors"
	"fmt"
	"net/http"
	"path"
	"strings"
	"sync"

	"golang.org/x/sync/singleflight"

	"github.com/timreynolds/vouch/internal/core"
	"github.com/timreynolds/vouch/internal/ecosystem"
)

const DefaultPathPrefix = "/maven/"

const mavenMetadataFile = "maven-metadata.xml"

// blobExtensions enumerates the file extensions Maven Central serves as binary
// artifacts (or sidecars / signatures we forward unchanged).
var blobExtensions = []string{
	".jar",
	".war",
	".aar",
	".zip",
	".tar.gz",
	".module",
	".sha1",
	".sha256",
	".sha512",
	".md5",
	".asc",
}

// checksumOrSignatureSuffixes are the sidecar suffixes the adapter must NOT
// emit secondary metadata requests for (we'd be asking for the checksum of a
// checksum).
var checksumOrSignatureSuffixes = []string{".sha1", ".sha256", ".sha512", ".md5", ".asc"}

type Adapter struct {
	pathPrefix string

	// apiBase is the root of the Maven Central search API used by
	// LookupPublishTime. Empty means the production default. Overridable for
	// tests.
	apiBase string

	// centralBase is the root of the Maven Central artifact repository used
	// by the publish-time HEAD fallback. Empty means the production default
	// (https://repo1.maven.org/maven2). Overridable for tests.
	centralBase string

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

// newAdapterWithCentral builds an Adapter with both a custom apiBase (the
// search.maven.org endpoint) and centralBase (the repo1.maven.org artifact
// repository used by the HEAD fallback). Used by tests to direct both upstream
// calls at httptest servers.
func newAdapterWithCentral(pathPrefix, apiBase, centralBase string) *Adapter {
	a := newAdapterWithAPI(pathPrefix, apiBase)
	a.centralBase = centralBase
	return a
}

func (a *Adapter) Name() string {
	return "maven"
}

func (a *Adapter) ParseRequest(r *http.Request) (*core.PackageRequest, error) {
	requestPath := r.URL.Path
	if !strings.HasPrefix(requestPath, a.pathPrefix) {
		return nil, nil
	}

	tail := strings.TrimLeft(strings.TrimPrefix(requestPath, a.pathPrefix), "/")
	if tail == "" {
		// Bare /maven/ — not a Maven artifact path. Reject so the
		// proxy returns 404 instead of forwarding to upstream's
		// HTML home page.
		return nil, nil
	}

	// Cap path length so a 4 KB tail doesn't waste a 502-bound upstream
	// call. Real Maven coordinates are reverse-DNS groups + artifact +
	// version + filename; even the longest sane combination is under
	// 512 chars (e.g. some org.springframework... paths approach 200).
	if len(tail) > 512 {
		return nil, fmt.Errorf("invalid Maven path (length %d > 512)", len(tail))
	}
	// Reject control characters before parsing so they never reach the
	// upstream HTTP client. A NUL byte in the path would otherwise
	// surface as a 502 (net/http refuses URLs containing NUL); LF/CR
	// would silently embed into the upstream coordinate.
	for _, r := range tail {
		if r < 0x20 || r == 0x7f {
			return nil, fmt.Errorf("invalid Maven path %q (control character)", requestPath)
		}
	}

	kind := classifyKind(tail)
	name, version := parseCoordinate(tail)
	// Maven artifact paths must conform to either
	//   <group>/<artifact>/<version>/<file>
	// or
	//   <group>/<artifact>/maven-metadata.xml.
	// parseCoordinate returns empty (name, version) when neither
	// shape matches; classifyKind returns Other for files with
	// extensions outside the Maven set. Reject any path that fails
	// both shape and extension checks instead of letting it proxy
	// through to upstream.
	if kind == core.RequestKindOther {
		return nil, nil
	}
	if name == "" {
		return nil, nil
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

func (a *Adapter) UpstreamPath(req core.PackageRequest) (string, error) {
	return strings.TrimLeft(strings.TrimPrefix(req.Path, a.pathPrefix), "/"), nil
}

func (a *Adapter) MetadataRequest(req core.PackageRequest) (*core.PackageRequest, error) {
	if req.Kind != core.RequestKindBlob {
		return nil, nil
	}
	if isChecksumOrSignature(req.Path) {
		return nil, nil
	}
	// Skip the maven-metadata.xml file itself (would only ever appear as Blob
	// if a caller mislabels it, but be defensive).
	if strings.HasSuffix(req.Path, "/"+mavenMetadataFile) {
		return nil, nil
	}
	// Maven Central serves .sha1 for every artifact; .sha256 and .sha512
	// only exist for publishers that opted in. Prefer the universal .sha1
	// (DistributionMetadata supports all three algorithms).
	sidecarPath := req.Path + ".sha1"
	return &core.PackageRequest{
		Ecosystem:   a.Name(),
		Name:        req.Name,
		Version:     req.Version,
		Kind:        core.RequestKindMetadata,
		Method:      http.MethodGet,
		Path:        sidecarPath,
		OriginalURL: sidecarPath,
	}, nil
}

func (a *Adapter) DistributionMetadata(metadataBody []byte, req core.PackageRequest) (ecosystem.DistributionMetadata, error) {
	if req.Kind != core.RequestKindBlob {
		return ecosystem.DistributionMetadata{}, nil
	}
	algo, hex, err := ParseChecksumSidecar(metadataBody)
	if err != nil {
		return ecosystem.DistributionMetadata{}, err
	}
	dist := ecosystem.DistributionMetadata{}
	switch algo {
	case "sha256":
		dist.Hash.SHA256 = hex
		dist.NativeDigest = "sha256:" + hex
	case "sha1":
		dist.Hash.Shasum = hex
		dist.NativeDigest = "sha1:" + hex
	default:
		return ecosystem.DistributionMetadata{}, fmt.Errorf("%w: unsupported checksum length %d", ErrMalformedMetadata, len(hex))
	}
	return dist, nil
}

func (a *Adapter) RewriteMetadata(artifact *core.Artifact, _ string) error {
	if artifact == nil {
		return nil
	}
	artifact.Headers.Del("Content-Length")
	artifact.Headers.Del("Etag")
	artifact.Headers.Del("Content-Encoding")
	artifact.ContentType = contentTypeForPath(artifact.Request.Path)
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

// classifyKind decides RequestKind from the trailing filename of a Maven path.
// Checksum and signature sidecars (.sha1, .sha256, .sha512, .md5, .asc) are
// classified as Metadata — they're verification data for an artifact, not
// fresh artifacts subject to cooldown.
func classifyKind(tail string) core.RequestKind {
	base := path.Base(tail)
	if base == mavenMetadataFile {
		return core.RequestKindMetadata
	}
	lower := strings.ToLower(base)
	if strings.HasSuffix(lower, ".pom") {
		return core.RequestKindMetadata
	}
	for _, suffix := range checksumOrSignatureSuffixes {
		if strings.HasSuffix(lower, suffix) {
			return core.RequestKindMetadata
		}
	}
	for _, ext := range blobExtensions {
		if strings.HasSuffix(lower, ext) {
			return core.RequestKindBlob
		}
	}
	return core.RequestKindOther
}

// parseCoordinate extracts (groupId:artifactId, version) from a Maven layout
// path like "com/example/foo/1.2.3/foo-1.2.3.jar". Returns empty strings when
// the path doesn't conform to either of the two Maven layouts:
//   - <group>/<artifact>/<version>/<file>
//   - <group>/<artifact>/maven-metadata.xml (artifact-level metadata, no version)
func parseCoordinate(tail string) (name, version string) {
	parts := strings.Split(tail, "/")
	if len(parts) < 3 {
		return "", ""
	}

	if parts[len(parts)-1] == mavenMetadataFile {
		group := strings.Join(parts[:len(parts)-2], ".")
		artifact := parts[len(parts)-2]
		if group == "" || artifact == "" {
			return "", ""
		}
		return group + ":" + artifact, ""
	}

	if len(parts) < 4 {
		return "", ""
	}
	group := strings.Join(parts[:len(parts)-3], ".")
	artifact := parts[len(parts)-3]
	ver := parts[len(parts)-2]
	if group == "" || artifact == "" || ver == "" {
		return "", ""
	}
	return group + ":" + artifact, ver
}

func isChecksumOrSignature(reqPath string) bool {
	lower := strings.ToLower(reqPath)
	for _, suffix := range checksumOrSignatureSuffixes {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}

func contentTypeForPath(reqPath string) string {
	lower := strings.ToLower(reqPath)
	switch {
	case strings.HasSuffix(lower, ".pom"), strings.HasSuffix(lower, "/"+mavenMetadataFile):
		return "application/xml"
	case strings.HasSuffix(lower, ".sha1"), strings.HasSuffix(lower, ".sha256"), strings.HasSuffix(lower, ".sha512"), strings.HasSuffix(lower, ".md5"):
		return "text/plain; charset=utf-8"
	case strings.HasSuffix(lower, ".asc"):
		return "application/pgp-signature"
	default:
		return ""
	}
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

var ErrMalformedMetadata = errors.New("malformed Maven metadata")
