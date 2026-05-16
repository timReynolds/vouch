package upstream

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/timreynolds/vouch/internal/core"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
)

type Client struct {
	base       *url.URL
	httpClient *http.Client
}

func NewClient(rawBaseURL string, httpClient *http.Client) (*Client, error) {
	base, err := url.Parse(rawBaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse upstream URL: %w", err)
	}
	if base.Scheme == "" || base.Host == "" {
		return nil, fmt.Errorf("upstream URL %q must include scheme and host", rawBaseURL)
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 60 * time.Second}
	}
	httpClient.Transport = otelhttp.NewTransport(httpClient.Transport)
	c := &Client{base: base, httpClient: httpClient}
	// Pin the redirect policy: Go's default follows up to 10 redirects to
	// ANY host. Without this hook a compromised upstream (or a registry's
	// edge CDN) could 301 to evil.com / RFC1918 / metadata endpoints and
	// vouch would happily fetch and cache the response as if from the
	// configured upstream. Restrict each hop to absoluteHostAllowed so
	// the redirect target stays on the same registry-vetted hosts the
	// initial request was bound to.
	httpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxFollowedRedirects {
			return fmt.Errorf("upstream: too many redirects (%d) chasing %s", len(via), via[0].URL)
		}
		if !c.absoluteHostAllowed(req.URL) {
			return fmt.Errorf("upstream: refusing redirect to %s (not in host allowlist for base %s)", req.URL.Host, base.Host)
		}
		return nil
	}
	return c, nil
}

// maxFollowedRedirects matches Go's default ceiling but is named here so
// tests can refer to it and operators can find the limit in one place.
const maxFollowedRedirects = 10

func (c *Client) Fetch(ctx context.Context, req core.PackageRequest, upstreamPath string) (*core.UpstreamResult, error) {
	start := time.Now()
	target, err := c.resolve(upstreamPath)
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, err
	}
	accept := req.Accept
	if accept == "" {
		accept = "*/*"
	}
	httpReq.Header.Set("Accept", accept)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	artifact := &core.Artifact{
		Request:     req,
		StatusCode:  resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Headers:     cloneResponseHeaders(resp.Header),
		FetchedAt:   time.Now().UTC(),
	}
	if req.Kind == core.RequestKindBlob && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		bodyFile, size, err := spoolResponseBody(resp.Body)
		if err != nil {
			return nil, err
		}
		artifact.BodyFile = bodyFile
		artifact.SizeBytes = size
	} else {
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil, err
		}
		artifact.Body = body
		artifact.SizeBytes = int64(len(body))
	}
	return &core.UpstreamResult{
		Artifact:   artifact,
		Duration:   time.Since(start),
		CacheState: core.CacheOutcomeBypass,
	}, nil
}

func spoolResponseBody(body io.Reader) (*core.BodyFile, int64, error) {
	file, err := os.CreateTemp("", "vouch-blob-*")
	if err != nil {
		return nil, 0, err
	}
	path := file.Name()
	size, copyErr := io.Copy(file, body)
	closeErr := file.Close()
	if copyErr != nil {
		_ = os.Remove(path)
		return nil, 0, copyErr
	}
	if closeErr != nil {
		_ = os.Remove(path)
		return nil, 0, closeErr
	}
	return core.NewBodyFile(path, true), size, nil
}

func (c *Client) resolve(upstreamPath string) (*url.URL, error) {
	if target, ok, err := c.absoluteURL(upstreamPath); ok || err != nil {
		return target, err
	}
	target := *c.base
	escapedPath := joinPath(c.base.EscapedPath(), upstreamPath)
	decodedPath, err := url.PathUnescape(escapedPath)
	if err != nil {
		return nil, fmt.Errorf("decode upstream path %q: %w", upstreamPath, err)
	}
	target.Path = decodedPath
	if escapedPath != decodedPath {
		target.RawPath = escapedPath
	}
	target.RawQuery = ""
	return &target, nil
}

func (c *Client) absoluteURL(raw string) (*url.URL, bool, error) {
	target, err := url.Parse(raw)
	if err != nil {
		return nil, false, fmt.Errorf("parse upstream URL %q: %w", raw, err)
	}
	if target.Scheme == "" && target.Host == "" {
		return nil, false, nil
	}
	if target.Scheme != "http" && target.Scheme != "https" {
		return nil, true, fmt.Errorf("absolute upstream URL %q uses unsupported scheme", raw)
	}
	if target.Host == "" {
		return nil, true, fmt.Errorf("absolute upstream URL %q must include host", raw)
	}
	if !c.absoluteHostAllowed(target) {
		return nil, true, fmt.Errorf("absolute upstream URL host %q is not allowed for base %q", target.Host, c.base.Host)
	}
	return target, true, nil
}

func (c *Client) absoluteHostAllowed(target *url.URL) bool {
	if strings.EqualFold(target.Host, c.base.Host) {
		return true
	}
	// Cross-host exceptions must also reject non-default ports.
	// target.Hostname() ignores the port, so without this guard a
	// request like https://files.pythonhosted.org:6379/... is accepted
	// purely because the hostname matches — which would let a client
	// use vouch as a port scanner against the allowlisted host (real
	// port-scan probe of the live deploy exposed this: ports 22, 80,
	// 6379, 5432, 8080 all returned 502 connection-refused while 443
	// returned 404, leaking the open-port state of the CDN host).
	if !defaultPortForScheme(target) {
		return false
	}
	if strings.EqualFold(c.base.Hostname(), "pypi.org") &&
		strings.EqualFold(target.Hostname(), "files.pythonhosted.org") {
		return true
	}
	// crates.io serves the sparse index at index.crates.io and .crate blobs at
	// static.crates.io. Allow the blob host when the configured base is the
	// index host.
	return strings.EqualFold(c.base.Hostname(), "index.crates.io") &&
		strings.EqualFold(target.Hostname(), "static.crates.io")
}

// defaultPortForScheme reports whether the URL uses the canonical port
// for its scheme (i.e. carries no explicit port). Used to lock the
// cross-host allowlist exceptions to ports 80/443 only.
func defaultPortForScheme(u *url.URL) bool {
	return u.Port() == ""
}

func joinPath(basePath, path string) string {
	basePath = strings.TrimRight(basePath, "/")
	path = strings.TrimLeft(path, "/")
	if basePath == "" {
		return "/" + path
	}
	if path == "" {
		return basePath + "/"
	}
	return basePath + "/" + path
}

func cloneResponseHeaders(headers http.Header) http.Header {
	cloned := make(http.Header, len(headers))
	for name, values := range headers {
		if shouldForwardHeader(name) {
			cloned[name] = append([]string(nil), values...)
		}
	}
	return cloned
}

func shouldForwardHeader(name string) bool {
	switch strings.ToLower(name) {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", "content-length", "content-encoding",
		// Vouch is not an authenticated registry; upstreams (e.g.
		// Cloudflare's _cfuvid bot-mitigation cookie from
		// registry.npmjs.org) have no business setting cookies on
		// clients. Dropping at the cache boundary means a captured
		// upstream response can never re-emit them either.
		"set-cookie":
		return false
	default:
		return true
	}
}
