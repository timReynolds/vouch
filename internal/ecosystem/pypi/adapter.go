package pypi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/timreynolds/vouch/internal/core"
	"github.com/timreynolds/vouch/internal/ecosystem"
)

const DefaultPathPrefix = "/pypi/"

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
	return "pypi"
}

func (a *Adapter) ParseRequest(r *http.Request) (*core.PackageRequest, error) {
	requestPath := r.URL.Path
	if !strings.HasPrefix(requestPath, a.pathPrefix) {
		return nil, nil
	}

	tail := strings.TrimLeft(strings.TrimPrefix(requestPath, a.pathPrefix), "/")
	if tail == "" {
		// Bare /pypi/ — per PEP 503 clients fetch /simple/<pkg>/
		// directly, never the registry root. Reject so the proxy
		// returns 404 instead of forwarding upstream's home page.
		return nil, nil
	}

	if strings.HasPrefix(tail, "simple/") || tail == "simple" {
		namePart := strings.TrimPrefix(tail, "simple/")
		namePart = strings.TrimPrefix(namePart, "simple")
		namePart = strings.Trim(namePart, "/")
		if namePart == "" || strings.Contains(namePart, "/") {
			// /pypi/simple/ root index is 41 MB and pip/uv never
			// fetch it in normal use; /pypi/simple/<pkg>/<extra>/
			// isn't a real PEP 503 shape either. Reject both.
			return nil, nil
		}
		name, err := decodePackageName(namePart)
		if err != nil {
			return nil, err
		}
		// Honour PEP 691 content negotiation: if the client asks for the
		// JSON simple form, propagate that Accept value upstream so PyPI
		// returns JSON instead of HTML. Default behaviour (no Accept or
		// HTML-preferred clients) stays HTML.
		accept := ""
		if acceptsPEP691JSONSimple(r.Header.Get("Accept")) {
			accept = pep691SimpleJSONAccept
		}
		return &core.PackageRequest{
			Ecosystem:   a.Name(),
			Name:        name,
			Kind:        core.RequestKindMetadata,
			Method:      r.Method,
			Path:        requestPath,
			OriginalURL: r.URL.String(),
			Accept:      accept,
		}, nil
	}

	if coordinatePart, after, ok := strings.Cut(tail, "/files/"); ok {
		parts := strings.Split(coordinatePart, "/")
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid PyPI distribution path %q", requestPath)
		}
		name, err := decodePackageName(parts[0])
		if err != nil {
			return nil, err
		}
		version, err := url.PathUnescape(parts[1])
		if err != nil {
			return nil, fmt.Errorf("decode PyPI version: %w", err)
		}
		if version == "" {
			return nil, fmt.Errorf("invalid PyPI version %q", version)
		}
		// Reject control characters in the version segment before any
		// upstream call. Otherwise a NUL'd version slips through to the
		// distribution lookup, doesn't match anything in the metadata,
		// and the request 403s "publish time unknown" instead of the
		// 400 it deserves.
		for _, r := range version {
			if r < 0x20 || r == 0x7f {
				return nil, fmt.Errorf("invalid PyPI version %q (control character)", version)
			}
		}
		// PEP 740 Sigstore provenance attestations are routed through
		// the same /files/_external/ scheme as wheels and tarballs, but
		// they're verification material — not policy-gated artifacts.
		// Treat them as kind=other so the default bundle's "cooldown
		// not required for request kind" rule fires and the request
		// flows through unverified (the attestation is the verification).
		kind := core.RequestKindBlob
		if strings.HasSuffix(after, "/provenance") {
			kind = core.RequestKindOther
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

	if strings.HasPrefix(tail, "packages/") {
		return &core.PackageRequest{
			Ecosystem:   a.Name(),
			Kind:        core.RequestKindBlob,
			Method:      r.Method,
			Path:        requestPath,
			OriginalURL: r.URL.String(),
		}, nil
	}

	namePart, ok := strings.CutSuffix(tail, "/json")
	if ok {
		// Accept both the bare proxy form ("<pkg>/json", "<pkg>/<ver>/json")
		// and the upstream-style "pypi/" prefixed form
		// ("pypi/<pkg>/json", "pypi/<pkg>/<ver>/json") that PyPI clients
		// produce when pointed at an index that already ends in "/pypi/".
		namePart = strings.TrimPrefix(namePart, "pypi/")
		segments := strings.Split(strings.Trim(namePart, "/"), "/")
		var (
			rawName    string
			rawVersion string
		)
		switch len(segments) {
		case 1:
			rawName = segments[0]
		case 2:
			rawName = segments[0]
			rawVersion = segments[1]
		}
		if rawName != "" {
			name, err := decodePackageName(rawName)
			if err != nil {
				return nil, err
			}
			version := ""
			if rawVersion != "" {
				decoded, err := url.PathUnescape(rawVersion)
				if err != nil {
					return nil, fmt.Errorf("decode PyPI version: %w", err)
				}
				version = decoded
			}
			return &core.PackageRequest{
				Ecosystem:   a.Name(),
				Name:        name,
				Version:     version,
				Kind:        core.RequestKindMetadata,
				Method:      r.Method,
				Path:        requestPath,
				OriginalURL: r.URL.String(),
			}, nil
		}
	}
	// Path doesn't match any of the PyPI URL shapes
	// (simple, packages/, <pkg>/<ver>/files/, <pkg>[/<ver>]/json,
	// _simple-json/<pkg>/). Reject so the proxy returns 404.
	return nil, nil
}

func (a *Adapter) UpstreamPath(req core.PackageRequest) (string, error) {
	switch req.Kind {
	case core.RequestKindMetadata:
		if isSimpleJSONInternalPath(req.Path, a.pathPrefix) {
			return "simple/" + url.PathEscape(normalizePackageName(req.Name)) + "/", nil
		}
		if isSimpleMetadataPath(req.Path, a.pathPrefix) {
			return "simple/" + url.PathEscape(normalizePackageName(req.Name)) + "/", nil
		}
		if req.Version != "" {
			return "pypi/" + url.PathEscape(normalizePackageName(req.Name)) + "/" + url.PathEscape(req.Version) + "/json", nil
		}
		return "pypi/" + metadataPath(req.Name), nil
	case core.RequestKindBlob:
		return upstreamDistributionPath(req.Path, req.OriginalURL, a.pathPrefix), nil
	default:
		return strings.TrimLeft(strings.TrimPrefix(req.Path, a.pathPrefix), "/"), nil
	}
}

func (a *Adapter) MetadataRequest(req core.PackageRequest) (*core.PackageRequest, error) {
	if req.Kind != core.RequestKindBlob || req.Name == "" || req.Version == "" {
		return nil, nil
	}
	// PEP 658 *.whl.metadata sidecars are not listed in the legacy JSON
	// API; their hash + upload time live in the PEP 691 JSON simple
	// index. Route those lookups through a distinct internal metadata
	// path with a JSON Accept header.
	if isCoreMetadataFilename(distributionFilename(req.Path, a.pathPrefix)) {
		metadataProxyPath := a.pathPrefix + simpleJSONInternalPrefix + url.PathEscape(normalizePackageName(req.Name)) + "/"
		return &core.PackageRequest{
			Ecosystem:   a.Name(),
			Name:        req.Name,
			Kind:        core.RequestKindMetadata,
			Method:      http.MethodGet,
			Path:        metadataProxyPath,
			OriginalURL: metadataProxyPath,
			Accept:      pep691SimpleJSONAccept,
		}, nil
	}
	metadataProxyPath := a.pathPrefix + metadataPath(req.Name)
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
	filename := distributionFilename(req.Path, a.pathPrefix)
	if isCoreMetadataFilename(filename) {
		return coreMetadataDistribution(metadataBody, filename, req)
	}
	return distributionMetadata(metadataBody, req, filename)
}

func (a *Adapter) RewriteMetadata(artifact *core.Artifact, publicBaseURL string) error {
	if artifact.Request.Kind != core.RequestKindMetadata {
		return nil
	}
	var (
		rewritten   []byte
		err         error
		contentType string
	)
	if isSimpleMetadataPath(artifact.Request.Path, a.pathPrefix) {
		// PEP 691 content negotiation: the same /simple/<pkg>/ URL may
		// have come back as HTML or as application/vnd.pypi.simple.v1+json
		// depending on what the client asked for. Dispatch on the
		// upstream Content-Type rather than the request path.
		if isPEP691JSONSimpleContentType(artifact.ContentType) {
			rewritten, err = RewriteSimpleJSONMetadataFileURLs(artifact.Body, artifact.Request.Name, publicBaseURL, a.pathPrefix)
			contentType = pep691SimpleJSONAccept
		} else if isHTMLContentType(artifact.ContentType) || artifact.ContentType == "" {
			rewritten, err = RewriteSimpleMetadataFileURLs(artifact.Body, artifact.Request.Name, publicBaseURL, a.pathPrefix)
			contentType = "text/html; charset=utf-8"
		} else {
			// Unknown Content-Type — pass through unchanged.
			return nil
		}
	} else {
		rewritten, err = RewriteMetadataFileURLs(artifact.Body, artifact.Request.Name, publicBaseURL, a.pathPrefix)
		contentType = "application/json"
	}
	if err != nil {
		return err
	}
	artifact.Body = rewritten
	artifact.SizeBytes = int64(len(rewritten))
	artifact.Headers.Del("Content-Length")
	artifact.Headers.Del("Etag")
	artifact.Headers.Del("Content-Encoding")
	artifact.ContentType = contentType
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
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	return json.NewEncoder(w).Encode(map[string]string{
		"error":  reason,
		"reason": reason,
	})
}

func metadataPath(packageName string) string {
	return url.PathEscape(normalizePackageName(packageName)) + "/json"
}

func decodePackageName(value string) (string, error) {
	decoded, err := url.PathUnescape(strings.Trim(value, "/"))
	if err != nil {
		return "", fmt.Errorf("decode PyPI package name: %w", err)
	}
	// PyPI doesn't formally cap name length, but pip's installed-package
	// records use VARCHAR-sized columns and real names rarely exceed
	// ~60 chars. 214 (mirroring npm) is generous and rejects 4 KB probes
	// at parse time instead of letting upstream return a 502.
	if len(decoded) > 214 {
		return "", fmt.Errorf("invalid PyPI package name (length %d > 214)", len(decoded))
	}
	if !validPackageName.MatchString(decoded) {
		return "", fmt.Errorf("invalid PyPI package name %q", decoded)
	}
	return normalizePackageName(decoded), nil
}

func normalizePackageName(name string) string {
	return packageNameSeparators.ReplaceAllString(strings.ToLower(name), "-")
}

func isSimpleMetadataPath(proxyPath, pathPrefix string) bool {
	tail := strings.TrimLeft(strings.TrimPrefix(proxyPath, pathPrefix), "/")
	return strings.HasPrefix(tail, "simple/")
}

const (
	// simpleJSONInternalPrefix marks an adapter-generated metadata
	// request that should fetch the PEP 691 JSON simple index. It is
	// distinct from the user-facing "simple/" prefix so the metadata
	// cache and upstream dedup never confuse the two.
	simpleJSONInternalPrefix = "_simple-json/"
	pep691SimpleJSONAccept   = "application/vnd.pypi.simple.v1+json"
)

func isSimpleJSONInternalPath(proxyPath, pathPrefix string) bool {
	tail := strings.TrimLeft(strings.TrimPrefix(proxyPath, pathPrefix), "/")
	return strings.HasPrefix(tail, simpleJSONInternalPrefix)
}

func isCoreMetadataFilename(filename string) bool {
	return strings.HasSuffix(filename, ".metadata")
}

// acceptsPEP691JSONSimple reports whether the client's Accept header
// expresses a higher preference for the JSON form of the PyPI Simple
// index than for any HTML-shaped form. Per PEP 691 the canonical type
// is application/vnd.pypi.simple.v1+json (or .latest+json), and per
// RFC 7231 §5.3.2 the q parameter selects between alternatives when
// the client lists more than one. When q-values tie or the client
// only sends a wildcard, we keep the historical HTML default — matches
// upstream pypi.org behaviour.
func acceptsPEP691JSONSimple(accept string) bool {
	if accept == "" {
		return false
	}
	var maxJSONQ, maxHTMLQ float64
	for _, part := range strings.Split(accept, ",") {
		entry := strings.TrimSpace(part)
		if entry == "" {
			continue
		}
		mediaType := entry
		q := 1.0
		if i := strings.Index(entry, ";"); i >= 0 {
			mediaType = strings.TrimSpace(entry[:i])
			for _, param := range strings.Split(entry[i+1:], ";") {
				kv := strings.SplitN(strings.TrimSpace(param), "=", 2)
				if len(kv) == 2 && strings.EqualFold(strings.TrimSpace(kv[0]), "q") {
					if parsed, err := strconv.ParseFloat(strings.TrimSpace(kv[1]), 64); err == nil {
						q = parsed
					}
				}
			}
		}
		mediaType = strings.ToLower(mediaType)
		switch {
		case strings.HasPrefix(mediaType, "application/vnd.pypi.simple.") && strings.HasSuffix(mediaType, "+json"):
			if q > maxJSONQ {
				maxJSONQ = q
			}
		case mediaType == "text/html",
			strings.HasPrefix(mediaType, "application/vnd.pypi.simple.") && strings.HasSuffix(mediaType, "+html"):
			if q > maxHTMLQ {
				maxHTMLQ = q
			}
		}
	}
	return maxJSONQ > 0 && maxJSONQ > maxHTMLQ
}

// isPEP691JSONSimpleContentType reports whether a Content-Type response
// header indicates a PEP 691 JSON Simple body.
func isPEP691JSONSimpleContentType(contentType string) bool {
	if contentType == "" {
		return false
	}
	mediaType := contentType
	if i := strings.Index(mediaType, ";"); i >= 0 {
		mediaType = mediaType[:i]
	}
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	return strings.HasPrefix(mediaType, "application/vnd.pypi.simple.") && strings.HasSuffix(mediaType, "+json")
}

// isHTMLContentType reports whether a Content-Type response header
// indicates the HTML form of the PyPI Simple index.
func isHTMLContentType(contentType string) bool {
	if contentType == "" {
		return false
	}
	mediaType := contentType
	if i := strings.Index(mediaType, ";"); i >= 0 {
		mediaType = mediaType[:i]
	}
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	return mediaType == "text/html" || mediaType == "application/vnd.pypi.simple.v1+html" || (strings.HasPrefix(mediaType, "application/vnd.pypi.simple.") && strings.HasSuffix(mediaType, "+html"))
}

func upstreamDistributionPath(proxyPath, originalURL, pathPrefix string) string {
	tail := strings.TrimLeft(strings.TrimPrefix(proxyPath, pathPrefix), "/")
	if _, upstreamPath, ok := strings.Cut(tail, "/files/"); ok {
		upstreamPath = strings.TrimLeft(upstreamPath, "/")
		if absoluteURL, ok := externalDistributionURL(upstreamPath, originalURL); ok {
			return absoluteURL
		}
		return upstreamPath
	}
	return tail
}

func distributionFilename(proxyPath, pathPrefix string) string {
	upstreamPath := upstreamDistributionPath(proxyPath, "", pathPrefix)
	if upstreamPath == "" {
		return ""
	}
	parsed, err := url.Parse(upstreamPath)
	escapedPath := upstreamPath
	if err == nil && parsed.Scheme != "" && parsed.Host != "" {
		escapedPath = parsed.EscapedPath()
	}
	filename, err := url.PathUnescape(escapedPath[strings.LastIndex(escapedPath, "/")+1:])
	if err != nil {
		return escapedPath[strings.LastIndex(escapedPath, "/")+1:]
	}
	return filename
}

func externalDistributionURL(upstreamPath, originalURL string) (string, bool) {
	rest, ok := strings.CutPrefix(upstreamPath, "_external/")
	if !ok {
		return "", false
	}
	scheme, rest, ok := strings.Cut(rest, "/")
	if !ok || (scheme != "http" && scheme != "https") {
		return "", false
	}
	escapedHost, escapedPath, ok := strings.Cut(rest, "/")
	if !ok {
		return "", false
	}
	host, err := url.PathUnescape(escapedHost)
	if err != nil || host == "" {
		return "", false
	}
	decodedPath, err := url.PathUnescape("/" + escapedPath)
	if err != nil {
		return "", false
	}
	target := url.URL{
		Scheme: scheme,
		Host:   host,
		Path:   decodedPath,
	}
	if decodedPath != "/"+escapedPath {
		target.RawPath = "/" + escapedPath
	}
	if originalURL != "" {
		if parsedOriginal, err := url.Parse(originalURL); err == nil {
			target.RawQuery = parsedOriginal.RawQuery
		}
	}
	return target.String(), true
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

var (
	ErrMalformedMetadata  = errors.New("malformed PyPI metadata")
	validPackageName      = regexp.MustCompile(`(?i)^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$`)
	packageNameSeparators = regexp.MustCompile(`[-_.]+`)
)
