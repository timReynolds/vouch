package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/timreynolds/vouch/internal/audit"
	cachepkg "github.com/timreynolds/vouch/internal/cache"
	"github.com/timreynolds/vouch/internal/core"
	"github.com/timreynolds/vouch/internal/ecosystem"
	metricspkg "github.com/timreynolds/vouch/internal/metrics"
	otelpkg "github.com/timreynolds/vouch/internal/otel"
	"github.com/timreynolds/vouch/internal/policy"
	"github.com/timreynolds/vouch/internal/truststate"
	"github.com/timreynolds/vouch/internal/upstream"
	"github.com/timreynolds/vouch/internal/verify"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
)

func packageAttrs(req core.PackageRequest) []attribute.KeyValue {
	return []attribute.KeyValue{
		attribute.String("vouch.ecosystem", req.Ecosystem),
		attribute.String("vouch.package", req.Name),
		attribute.String("vouch.version", req.Version),
	}
}

type Proxy struct {
	adapter              ecosystem.Adapter
	upstream             *upstream.Client
	policy               *policy.Engine
	audit                audit.Recorder
	cache                cachepkg.Store
	trustState           truststate.Store
	provenance           verify.ProvenanceVerifier
	pathPrefix           string
	publicURL            string
	logger               *slog.Logger
	now                  func() time.Time
	metadataTTL          time.Duration
	metrics              *metricspkg.Metrics
	metadataFilter       MetadataFilter
	clientIdentityHeader string
	dedup                upstreamDedup
}

// MetadataFilter post-processes a metadata response body to remove entries
// that policy denies. Adapters that do not support filtering may leave this
// nil. Implementations must return the input unchanged when no entries are
// removed.
type MetadataFilter func(ctx context.Context, artifact *core.Artifact) (body []byte, removed []string, err error)

type ProxyConfig struct {
	Adapter        ecosystem.Adapter
	Upstream       *upstream.Client
	Policy         *policy.Engine
	Audit          audit.Recorder
	Cache          cachepkg.Store
	TrustState     truststate.Store
	Provenance     verify.ProvenanceVerifier
	PathPrefix     string
	PublicURL      string
	Logger         *slog.Logger
	MetadataTTL    time.Duration
	Metrics        *metricspkg.Metrics
	MetadataFilter MetadataFilter

	// ClientIdentityHeader names a request header that an upstream auth
	// proxy may set with the authenticated principal. When set AND the
	// header is present on the request, its value is recorded as the
	// audit log's client_identity. Empty = always "anonymous".
	ClientIdentityHeader string
}

func NewProxy(config ProxyConfig) (*Proxy, error) {
	if config.Adapter == nil {
		return nil, errors.New("adapter is required")
	}
	if config.Upstream == nil {
		return nil, errors.New("upstream client is required")
	}
	if config.Policy == nil {
		return nil, errors.New("policy engine is required")
	}
	if config.Audit == nil {
		config.Audit = audit.NewNoopRecorder()
	}
	if config.TrustState == nil {
		config.TrustState = truststate.NewNoopStore()
	}
	if config.Logger == nil {
		config.Logger = slog.Default()
	}
	metadataTTL := config.MetadataTTL
	if metadataTTL <= 0 {
		metadataTTL = cachepkg.DefaultMetadataTTL
	}
	return &Proxy{
		adapter:              config.Adapter,
		upstream:             config.Upstream,
		policy:               config.Policy,
		audit:                config.Audit,
		cache:                config.Cache,
		trustState:           config.TrustState,
		provenance:           config.Provenance,
		pathPrefix:           config.PathPrefix,
		publicURL:            strings.TrimRight(config.PublicURL, "/"),
		logger:               config.Logger,
		now:                  func() time.Time { return time.Now().UTC() },
		metadataTTL:          metadataTTL,
		metrics:              config.Metrics,
		metadataFilter:       config.MetadataFilter,
		clientIdentityHeader: config.ClientIdentityHeader,
	}, nil
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	logState := newProxyRequestLog(p.adapter.Name())
	metricReq := core.PackageRequest{
		Ecosystem:   p.adapter.Name(),
		Kind:        core.RequestKindOther,
		Method:      r.Method,
		Path:        r.URL.Path,
		OriginalURL: r.URL.String(),
	}
	wrapped := &statusTrackingResponseWriter{ResponseWriter: w}
	w = wrapped
	// Set defence-in-depth response headers on every response.
	// nosniff prevents browsers (e.g. a misconfigured CI viewer) from
	// MIME-sniffing tarballs/jars as HTML/script. Vouch only serves
	// machine-readable content; this header costs nothing.
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// Lift the upstream auth-proxy's identity header into context so
	// audit entries carry it as client_identity. Bounded to 256 chars
	// and sanitised of control bytes so a misbehaving auth proxy can't
	// flood the audit_log column or smuggle log-injection payloads.
	ctx := r.Context()
	if p.clientIdentityHeader != "" {
		if v := r.Header.Get(p.clientIdentityHeader); v != "" {
			ctx = context.WithValue(ctx, clientIdentityContextKey{}, sanitiseClientIdentity(v))
		}
	}
	r = r.WithContext(context.WithValue(ctx, proxyRequestLogContextKey{}, logState))
	defer func(ctx context.Context) {
		duration := time.Since(start)
		status := wrapped.statusCode()
		logState.log(ctx, p.logger, status, duration)
		p.metrics.RecordRequest(metricReq, status, duration)
		p.flushAudit(ctx, logState, status)
	}(r.Context())

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		req := &core.PackageRequest{
			Ecosystem:   p.adapter.Name(),
			Kind:        core.RequestKindOther,
			Method:      r.Method,
			Path:        r.URL.Path,
			OriginalURL: r.URL.String(),
		}
		p.record(r.Context(), req, core.PolicyDecision{Decision: core.PolicyDeny, Reason: "method not allowed"}, defaultVerificationResult(), core.CacheOutcomeBypass, 0, nil)
		// RFC 7231 §6.5.5 requires an Allow header on 405 listing the
		// methods the resource does support. Without it, conformant
		// clients (and some CDNs) treat the response as malformed.
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	packageRequest, err := p.adapter.ParseRequest(r)
	if err != nil {
		p.writeParseError(w, r, err)
		return
	}
	if packageRequest == nil {
		req := &core.PackageRequest{
			Ecosystem:   p.adapter.Name(),
			Kind:        core.RequestKindOther,
			Method:      r.Method,
			Path:        r.URL.Path,
			OriginalURL: r.URL.String(),
		}
		// Adapters return nil for paths that don't match a known registry
		// shape (e.g. /pypi/, /maven/about, /crates/random/garbage). Don't
		// forward these upstream — they'd return the registry's HTML home
		// page, scripts, and cookies, none of which a registry proxy
		// should be serving.
		p.record(r.Context(), req, core.PolicyDecision{Decision: core.PolicyDeny, Reason: "not a registry path"}, defaultVerificationResult(), core.CacheOutcomeBypass, 0, nil)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not a registry path\n"))
		return
	}
	metricReq = *packageRequest

	// A structurally malformed blob request (e.g. /npm/lodash/-/ — a tarball
	// path with no version) is not a policy decision, so route it around
	// the policy engine with a 400 instead of letting it fall into the
	// publish-time-unknown deny path.
	if packageRequest.Kind == core.RequestKindBlob && (packageRequest.Name == "" || packageRequest.Version == "") {
		p.record(r.Context(), packageRequest, core.PolicyDecision{Decision: core.PolicyDeny, Reason: "missing package name or version"}, defaultVerificationResult(), core.CacheOutcomeBypass, 0, nil)
		_ = p.adapter.SerializeError(w, packageRequest, http.StatusBadRequest, "missing package name or version")
		return
	}

	distribution, fetchResult := p.distributionMetadata(r.Context(), *packageRequest)
	// If we *attempted* a metadata fetch and it failed at the transport
	// layer or returned a non-2xx status, that's not a policy decision —
	// it's a delivery failure. Pass 404s through and map 5xx / network
	// errors to 502 instead of letting them fall into the empty
	// DistributionMetadata + publish-time-unknown deny path.
	if status, ok := fetchFailureStatus(fetchResult); ok {
		reason := "upstream not found"
		if status == http.StatusBadGateway {
			reason = "upstream fetch failed"
		}
		p.record(r.Context(), packageRequest, core.PolicyDecision{Reason: reason}, defaultVerificationResult(), core.CacheOutcomeBypass, 0, nil)
		_ = p.adapter.SerializeError(w, packageRequest, status, reason)
		return
	}
	publishedAt := distribution.PublishedAt
	trust := p.loadTrustSnapshot(r.Context(), *packageRequest)
	preFetchDecision := p.evaluatePolicy(r.Context(), policy.EvaluationInput{
		Phase:       policy.PolicyPhasePreFetch,
		Request:     *packageRequest,
		PublishedAt: publishedAt,
		Now:         p.now(),
	})
	if preFetchDecision.Decision == core.PolicyDeny {
		p.record(r.Context(), packageRequest, preFetchDecision, core.VerificationResult{}, core.CacheOutcomeBypass, 0, nil)
		reason := preFetchDecision.Reason
		if preFetchDecision.TTL > 0 {
			reason = fmt.Sprintf("%s; retry after %s", reason, preFetchDecision.TTL.Round(time.Second))
			w.Header().Set("Retry-After", fmt.Sprintf("%.0f", preFetchDecision.TTL.Seconds()))
			// Align HTTP cache semantics with the deny duration: Retry-After
			// tells the requesting client, Cache-Control tells every
			// intermediate cache between vouch and the client (browsers,
			// CDN edges, corporate proxies). Without this an aggressive
			// cache could re-serve the 403 after Retry-After expires, or
			// (worse for UX) re-serve it even after upstream has aged the
			// version out of cooldown.
			w.Header().Set("Cache-Control", fmt.Sprintf("public, max-age=%.0f", preFetchDecision.TTL.Seconds()))
		}
		_ = p.adapter.SerializeError(w, packageRequest, http.StatusForbidden, reason)
		return
	}

	verification := defaultVerificationResult()
	switch packageRequest.Kind {
	case core.RequestKindMetadata:
		artifact, cacheOutcome, upstreamDuration, err := p.fetchMetadata(r.Context(), *packageRequest)
		if err != nil {
			p.logger.Error("upstream fetch failed", "error", err, "ecosystem", packageRequest.Ecosystem, "package", packageRequest.Name, "version", packageRequest.Version)
			p.record(r.Context(), packageRequest, core.PolicyDecision{Decision: core.PolicyDeny, Reason: "upstream fetch failed"}, core.VerificationResult{}, cacheOutcome, upstreamDuration, nil)
			_ = p.adapter.SerializeError(w, packageRequest, http.StatusBadGateway, "upstream fetch failed")
			return
		}
		// Don't pass an upstream non-2xx body through verbatim. The upstream's
		// error body may leak backend storage details (e.g. crates.io's index
		// is on S3 and 404s return an XML <Error><Code>NoSuchKey></Error>) and
		// the content-type / shape is inconsistent with what vouch promises
		// elsewhere. Re-emit a clean error using the adapter's own format.
		if failStatus, ok := fetchFailureStatus(&metadataFetchResult{StatusCode: artifact.StatusCode}); ok {
			reason := "upstream not found"
			if failStatus == http.StatusBadGateway {
				reason = "upstream fetch failed"
			}
			p.record(r.Context(), packageRequest, core.PolicyDecision{Reason: reason}, defaultVerificationResult(), cacheOutcome, upstreamDuration, nil)
			_ = p.adapter.SerializeError(w, packageRequest, failStatus, reason)
			return
		}
		if artifact.StatusCode >= 200 && artifact.StatusCode < 300 {
			p.rewriteMetadata(artifact)
			p.filterMetadata(r.Context(), artifact)
		}
		postFetchDecision, verification := p.postFetchDecision(r.Context(), packageRequest, publishedAt, preFetchDecision, verification, cacheOutcome, trust)
		if postFetchDecision.Decision == core.PolicyDeny {
			p.record(r.Context(), packageRequest, postFetchDecision, verification, cacheOutcome, upstreamDuration, artifact)
			_ = p.adapter.SerializeError(w, packageRequest, http.StatusBadGateway, policyDenyReason(postFetchDecision))
			return
		}
		p.record(r.Context(), packageRequest, postFetchDecision, verification, cacheOutcome, upstreamDuration, artifact)
		if err := p.adapter.SerializeResponse(w, r, artifact); err != nil {
			p.logger.Error("serialize response failed", "error", err)
		}
		return
	case core.RequestKindBlob:
		if artifact, ok := p.cachedBlob(r.Context(), *packageRequest, distribution); ok {
			defer closeArtifact(p.logger, artifact)
			verification = p.verifyBlob(r.Context(), artifact, distribution, preFetchDecision.Required)
			postFetchDecision, verification := p.postFetchDecision(r.Context(), packageRequest, publishedAt, preFetchDecision, verification, core.CacheOutcomeHitCold, trust)
			if postFetchDecision.Decision == core.PolicyDeny {
				p.record(r.Context(), packageRequest, postFetchDecision, verification, core.CacheOutcomeHitCold, 0, artifact)
				_ = p.adapter.SerializeError(w, packageRequest, http.StatusBadGateway, policyDenyReason(postFetchDecision))
				return
			}
			p.recordTrustState(r.Context(), *packageRequest, verification)
			p.record(r.Context(), packageRequest, postFetchDecision, verification, core.CacheOutcomeHitCold, 0, artifact)
			if err := p.adapter.SerializeResponse(w, r, artifact); err != nil {
				p.logger.Error("serialize response failed", "error", err)
			}
			return
		}
	}

	cacheOutcome := p.missOutcome(packageRequest.Kind)
	upstreamPath, err := p.adapter.UpstreamPath(*packageRequest)
	if err != nil {
		p.logger.Error("upstream path resolution failed", "error", err, "ecosystem", packageRequest.Ecosystem, "package", packageRequest.Name, "version", packageRequest.Version)
		p.record(r.Context(), packageRequest, core.PolicyDecision{Decision: core.PolicyDeny, Reason: "upstream path resolution failed"}, core.VerificationResult{}, cacheOutcome, 0, nil)
		_ = p.adapter.SerializeError(w, packageRequest, http.StatusBadRequest, err.Error())
		return
	}
	result, shared, err := p.dedup.doBlob(*packageRequest, func() (*core.UpstreamResult, error) {
		return p.fetchUpstream(r.Context(), *packageRequest, upstreamPath)
	})
	if shared {
		p.metrics.RecordUpstreamDedup(*packageRequest, "blob")
	}
	if err != nil {
		p.logger.Error("upstream fetch failed", "error", err, "ecosystem", packageRequest.Ecosystem, "package", packageRequest.Name, "version", packageRequest.Version)
		p.record(r.Context(), packageRequest, core.PolicyDecision{Decision: core.PolicyDeny, Reason: "upstream fetch failed"}, core.VerificationResult{}, cacheOutcome, 0, nil)
		_ = p.adapter.SerializeError(w, packageRequest, http.StatusBadGateway, "upstream fetch failed")
		return
	}
	if result == nil || result.Artifact == nil {
		p.logger.Error("upstream fetch failed", "error", "upstream fetch returned no artifact", "ecosystem", packageRequest.Ecosystem, "package", packageRequest.Name, "version", packageRequest.Version)
		p.record(r.Context(), packageRequest, core.PolicyDecision{Decision: core.PolicyDeny, Reason: "upstream fetch failed"}, core.VerificationResult{}, cacheOutcome, 0, nil)
		_ = p.adapter.SerializeError(w, packageRequest, http.StatusBadGateway, "upstream fetch failed")
		return
	}

	artifact := result.Artifact
	defer closeArtifact(p.logger, artifact)
	// Mirror the metadata-path guard: don't pass an upstream non-2xx body
	// through verbatim from the blob / other fallthrough. Upstream 404s
	// for missing artifacts (or, e.g., missing PEP 740 provenance) used to
	// emit the upstream HTML 404 page through SerializeResponse below
	// because http.ServeContent isn't reached for non-2xx and the adapter
	// blindly forwarded the body. Re-emit a clean adapter-formatted error.
	if failStatus, ok := fetchFailureStatus(&metadataFetchResult{StatusCode: artifact.StatusCode}); ok {
		reason := "upstream not found"
		if failStatus == http.StatusBadGateway {
			reason = "upstream fetch failed"
		}
		p.record(r.Context(), packageRequest, core.PolicyDecision{Reason: reason}, defaultVerificationResult(), cacheOutcome, result.Duration, nil)
		_ = p.adapter.SerializeError(w, packageRequest, failStatus, reason)
		return
	}
	finalDecision := preFetchDecision
	if artifact.StatusCode >= 200 && artifact.StatusCode < 300 {
		switch packageRequest.Kind {
		case core.RequestKindMetadata:
			p.rewriteMetadata(artifact)
			p.filterMetadata(r.Context(), artifact)
		case core.RequestKindBlob:
			verification = p.verifyBlob(r.Context(), artifact, distribution, preFetchDecision.Required)
		}

		finalDecision, verification = p.postFetchDecision(r.Context(), packageRequest, publishedAt, preFetchDecision, verification, cacheOutcome, trust)
		if finalDecision.Decision == core.PolicyDeny {
			p.record(r.Context(), packageRequest, finalDecision, verification, cacheOutcome, result.Duration, artifact)
			_ = p.adapter.SerializeError(w, packageRequest, http.StatusBadGateway, policyDenyReason(finalDecision))
			return
		}
		if packageRequest.Kind == core.RequestKindBlob && artifact.NativeDigest != "" && verificationSatisfiesRequired(verification, preFetchDecision.Required) {
			p.putBlob(r.Context(), artifact)
			p.recordTrustState(r.Context(), *packageRequest, verification)
		}
	}

	p.record(r.Context(), packageRequest, finalDecision, verification, cacheOutcome, result.Duration, artifact)
	if err := p.adapter.SerializeResponse(w, r, artifact); err != nil {
		p.logger.Error("serialize response failed", "error", err)
	}
}

// postFetchDecision runs the post-fetch policy. It also sets
// verification.TrustDowngraded when the deny reason is a trust downgrade, so
// callers don't repeat that bookkeeping at every call site.
func (p *Proxy) postFetchDecision(ctx context.Context, req *core.PackageRequest, publishedAt *time.Time, preFetchDecision core.PolicyDecision, verification core.VerificationResult, cacheOutcome core.CacheOutcome, trust truststate.Snapshot) (core.PolicyDecision, core.VerificationResult) {
	decision := p.evaluatePolicy(ctx, policy.EvaluationInput{
		Phase:          policy.PolicyPhasePostFetch,
		Request:        *req,
		PublishedAt:    publishedAt,
		Required:       preFetchDecision.Required,
		Verification:   verification,
		CacheOutcome:   cacheOutcome,
		BestTrustLevel: trust.Level,
		Now:            p.now(),
	})
	if decision.Reason == policy.ReasonTrustDowngrade {
		verification.TrustDowngraded = true
	}
	return decision, verification
}

// Read failures are logged but treated as "no prior state" so a transient
// store outage does not block all traffic.
func (p *Proxy) loadTrustSnapshot(ctx context.Context, req core.PackageRequest) truststate.Snapshot {
	if req.Kind != core.RequestKindBlob {
		return truststate.Snapshot{}
	}
	snap, err := p.trustState.Get(ctx, req.Ecosystem, req.Name)
	if err != nil {
		p.logger.Warn("trust state read failed", "error", err, "ecosystem", req.Ecosystem, "package", req.Name)
		return truststate.Snapshot{}
	}
	return snap
}

// Write failures are logged but never block the response.
func (p *Proxy) recordTrustState(ctx context.Context, req core.PackageRequest, verification core.VerificationResult) {
	if req.Kind != core.RequestKindBlob {
		return
	}
	level := verification.TrustLevel()
	if level == core.TrustLevelNone {
		return
	}
	if err := p.trustState.Upsert(ctx, req.Ecosystem, req.Name, req.Version, level, p.now()); err != nil {
		p.logger.Warn("trust state write failed", "error", err, "ecosystem", req.Ecosystem, "package", req.Name, "version", req.Version)
	}
}

func (p *Proxy) evaluatePolicy(ctx context.Context, input policy.EvaluationInput) core.PolicyDecision {
	decision := p.policy.Evaluate(ctx, input)
	p.metrics.RecordPolicyDecision(input.Request, string(input.Phase), decision)
	return decision
}

func policyDenyReason(decision core.PolicyDecision) string {
	if decision.Reason != "" {
		return decision.Reason
	}
	return "policy denied request"
}

// metadataFetchResult communicates the outcome of the metadata sidecar
// fetch back to ServeHTTP so it can distinguish "policy denied an
// otherwise-valid request" from "upstream said the package doesn't
// exist". A nil *metadataFetchResult means no fetch was attempted
// (the adapter didn't ask for one).
type metadataFetchResult struct {
	StatusCode int   // upstream status, 0 if we never reached an HTTP response
	Err        error // transport or parse error; nil on a successful HTTP exchange
}

// fetchFailureStatus inspects the result of a metadata sidecar fetch and
// returns the client-facing HTTP status to use when the failure should
// short-circuit the policy path. ok=false means there is no failure to
// surface (no fetch attempted, or the fetch succeeded with a 2xx).
func fetchFailureStatus(result *metadataFetchResult) (int, bool) {
	if result == nil {
		return 0, false
	}
	if result.Err != nil {
		return http.StatusBadGateway, true
	}
	switch {
	case result.StatusCode == 0:
		return 0, false
	case result.StatusCode == http.StatusNotFound:
		return http.StatusNotFound, true
	case result.StatusCode >= 200 && result.StatusCode < 300:
		return 0, false
	case result.StatusCode == http.StatusGone:
		return http.StatusNotFound, true
	default:
		return http.StatusBadGateway, true
	}
}

func (p *Proxy) distributionMetadata(ctx context.Context, req core.PackageRequest) (ecosystem.DistributionMetadata, *metadataFetchResult) {
	metadataReq, err := p.adapter.MetadataRequest(req)
	if err != nil {
		p.logger.Warn("distribution metadata request build failed", "error", err, "ecosystem", req.Ecosystem, "package", req.Name, "version", req.Version)
		return ecosystem.DistributionMetadata{}, nil
	}
	if metadataReq == nil {
		return ecosystem.DistributionMetadata{}, nil
	}

	artifact, _, _, err := p.fetchMetadata(ctx, *metadataReq)
	if err != nil {
		return ecosystem.DistributionMetadata{}, &metadataFetchResult{Err: err}
	}
	if artifact == nil {
		return ecosystem.DistributionMetadata{}, &metadataFetchResult{Err: errors.New("upstream returned no artifact")}
	}
	if artifact.StatusCode < 200 || artifact.StatusCode >= 300 {
		return ecosystem.DistributionMetadata{}, &metadataFetchResult{StatusCode: artifact.StatusCode}
	}
	fetchOK := &metadataFetchResult{StatusCode: artifact.StatusCode}
	metadata, err := p.adapter.DistributionMetadata(artifact.Body, req)
	if err != nil {
		p.logger.Warn("distribution metadata parse failed", "error", err, "ecosystem", req.Ecosystem, "package", req.Name, "version", req.Version)
		return ecosystem.DistributionMetadata{}, fetchOK
	}
	// Primary metadata for some ecosystems (maven, rubygems, crates) does not
	// carry per-version publish timestamps. Fall back to the adapter's
	// optional PublishTimeSource when available so the cooldown policy can
	// evaluate. Errors and !ok leave PublishedAt nil (same denial behaviour as
	// before this fallback existed).
	if metadata.PublishedAt == nil && req.Name != "" && req.Version != "" {
		if source, ok := p.adapter.(ecosystem.PublishTimeSource); ok {
			if t, ok, err := source.LookupPublishTime(ctx, req.Name, req.Version); err != nil {
				p.logger.Warn("publish time lookup failed", "error", err, "ecosystem", req.Ecosystem, "package", req.Name, "version", req.Version)
			} else if ok {
				metadata.PublishedAt = &t
			}
		}
	}
	return metadata, fetchOK
}

func (p *Proxy) fetchMetadata(ctx context.Context, req core.PackageRequest) (*core.Artifact, core.CacheOutcome, time.Duration, error) {
	if p.cache != nil {
		artifact, ok, err := p.cache.GetMetadata(ctx, req, p.now())
		if err != nil {
			p.logger.Warn("metadata cache read failed", "error", err, "package", req.Name)
		} else if ok {
			return artifact, core.CacheOutcomeHitCold, 0, nil
		}
	}

	cacheOutcome := p.missOutcome(req.Kind)
	upstreamPath, err := p.adapter.UpstreamPath(req)
	if err != nil {
		return nil, cacheOutcome, 0, err
	}
	result, shared, err := p.dedup.doMetadata(req, func() (*core.UpstreamResult, error) {
		return p.fetchUpstream(ctx, req, upstreamPath)
	})
	if shared {
		p.metrics.RecordUpstreamDedup(req, "metadata")
	}
	if err != nil {
		return nil, cacheOutcome, 0, err
	}
	if result == nil || result.Artifact == nil {
		return nil, cacheOutcome, 0, errors.New("upstream fetch returned no artifact")
	}
	if p.cache != nil && result.Artifact.StatusCode >= 200 && result.Artifact.StatusCode < 300 {
		if err := p.cache.PutMetadata(ctx, result.Artifact, p.metadataTTL, p.now()); err != nil {
			p.logger.Warn("metadata cache write failed", "error", err, "package", req.Name)
		}
	}
	return result.Artifact, cacheOutcome, result.Duration, nil
}

func (p *Proxy) fetchUpstream(ctx context.Context, req core.PackageRequest, upstreamPath string) (*core.UpstreamResult, error) {
	ctx, span := otel.Tracer(otelpkg.TracerName).Start(ctx, "upstream.fetch")
	defer span.End()
	span.SetAttributes(packageAttrs(req)...)
	span.SetAttributes(attribute.String("vouch.upstream.path", upstreamPath))

	start := time.Now()
	result, err := p.upstream.Fetch(ctx, req, upstreamPath)
	duration := time.Since(start)
	status := "error"
	if result != nil {
		duration = result.Duration
		if result.Artifact != nil {
			status = fmt.Sprintf("%d", result.Artifact.StatusCode)
		}
	}
	span.SetAttributes(attribute.String("vouch.upstream.status", status))
	if err != nil {
		span.RecordError(err)
	}
	p.metrics.RecordUpstreamLatency(req, status, duration)
	return result, err
}

func (p *Proxy) cachedBlob(ctx context.Context, req core.PackageRequest, distribution ecosystem.DistributionMetadata) (*core.Artifact, bool) {
	if p.cache == nil {
		return nil, false
	}
	artifact, ok, err := p.cache.GetBlob(ctx, req, distribution.NativeDigest)
	if err != nil {
		p.logger.Warn("blob cache read failed", "error", err, "package", req.Name, "version", req.Version)
		return nil, false
	}
	if !ok {
		return nil, false
	}
	verification := p.verifyBlob(ctx, artifact, distribution, core.VerificationSpec{RequireHash: true})
	if verification.Hash != core.VerificationOK {
		p.logger.Warn("cached blob failed verification", "package", req.Name, "version", req.Version, "reason", verification.FailureReason)
		closeArtifact(p.logger, artifact)
		return nil, false
	}
	return artifact, true
}

func (p *Proxy) putBlob(ctx context.Context, artifact *core.Artifact) {
	if p.cache == nil {
		return
	}
	if err := p.cache.PutBlob(ctx, artifact); err != nil {
		p.logger.Warn("blob cache write failed", "error", err, "package", artifact.Request.Name, "version", artifact.Request.Version)
	}
}

func (p *Proxy) missOutcome(kind core.RequestKind) core.CacheOutcome {
	if p.cache == nil || (kind != core.RequestKindMetadata && kind != core.RequestKindBlob) {
		return core.CacheOutcomeBypass
	}
	return core.CacheOutcomeMiss
}

func (p *Proxy) rewriteMetadata(artifact *core.Artifact) {
	if err := p.adapter.RewriteMetadata(artifact, p.publicURL); err != nil {
		p.logger.Warn("metadata rewrite failed", "error", err, "ecosystem", artifact.Request.Ecosystem, "package", artifact.Request.Name)
		return
	}
}

func (p *Proxy) filterMetadata(ctx context.Context, artifact *core.Artifact) {
	if p.metadataFilter == nil || artifact == nil {
		return
	}
	body, removed, err := p.metadataFilter(ctx, artifact)
	if err != nil {
		p.logger.Warn("metadata filter failed", "error", err, "ecosystem", artifact.Request.Ecosystem, "package", artifact.Request.Name)
		return
	}
	if len(removed) == 0 {
		return
	}
	artifact.Body = body
	artifact.SizeBytes = int64(len(body))
	artifact.Headers.Del("Content-Length")
	artifact.Headers.Del("Etag")
	artifact.Headers.Del("Content-Encoding")
	p.logger.Info("metadata versions filtered",
		"ecosystem", artifact.Request.Ecosystem,
		"package", artifact.Request.Name,
		"removed_count", len(removed),
		"removed_sample", sampleVersions(removed, 5),
	)
}

func sampleVersions(removed []string, max int) []string {
	if len(removed) <= max {
		return removed
	}
	return removed[:max]
}

func (p *Proxy) verifyBlob(ctx context.Context, artifact *core.Artifact, distribution ecosystem.DistributionMetadata, required core.VerificationSpec) core.VerificationResult {
	ctx, span := otel.Tracer(otelpkg.TracerName).Start(ctx, "verify.blob")
	defer span.End()
	if artifact != nil {
		span.SetAttributes(packageAttrs(artifact.Request)...)
	}
	span.SetAttributes(
		attribute.Bool("vouch.verify.require_hash", required.RequireHash),
		attribute.Bool("vouch.verify.require_provenance", required.RequireProvenance),
	)

	body, err := artifact.OpenBody()
	if err != nil {
		return core.VerificationResult{
			Hash:          core.VerificationInvalid,
			Provenance:    core.VerificationNotRequired,
			FailureReason: fmt.Sprintf("open artifact body: %v", err),
		}
	}
	result, sha256Hex := verify.VerifyHashReaderContext(ctx, body, hashExpectation(distribution.Hash))
	_ = body.Close()
	artifact.SHA256 = sha256Hex
	artifact.NativeDigest = distribution.NativeDigest
	if result.Hash == core.VerificationMissing {
		result.FailureReason = "registry metadata did not include a supported digest"
	}
	if result.Hash != core.VerificationOK {
		return result
	}
	if required.RequireProvenance {
		if p.provenance == nil {
			result.Provenance = core.VerificationUnsupported
			result.FailureReason = "provenance verification is required but no verifier is configured"
			return result
		}
		provenance := p.provenance.VerifyProvenance(ctx, artifact)
		result.Provenance = provenance.Provenance
		result.SignerIdentity = provenance.SignerIdentity
		if provenance.SubjectDigest != "" {
			result.SubjectDigest = provenance.SubjectDigest
		}
		if provenance.FailureReason != "" {
			result.FailureReason = provenance.FailureReason
		}
	}
	return result
}

func closeArtifact(logger *slog.Logger, artifact *core.Artifact) {
	if artifact == nil {
		return
	}
	if err := artifact.Close(); err != nil && logger != nil {
		logger.Warn("artifact cleanup failed", "error", err, "ecosystem", artifact.Request.Ecosystem, "package", artifact.Request.Name, "version", artifact.Request.Version)
	}
}

func verificationSatisfiesRequired(result core.VerificationResult, required core.VerificationSpec) bool {
	if required.RequireHash && result.Hash != core.VerificationOK {
		return false
	}
	if required.RequireProvenance && result.Provenance != core.VerificationOK {
		return false
	}
	return true
}

func hashExpectation(expected ecosystem.HashExpectation) verify.HashExpectation {
	return verify.HashExpectation{
		Integrity: expected.Integrity,
		Shasum:    expected.Shasum,
		SHA256:    expected.SHA256,
	}
}

func (p *Proxy) writeParseError(w http.ResponseWriter, r *http.Request, err error) {
	req := &core.PackageRequest{
		Ecosystem:   p.adapter.Name(),
		Kind:        core.RequestKindOther,
		Method:      r.Method,
		Path:        r.URL.Path,
		OriginalURL: r.URL.String(),
	}
	p.record(r.Context(), req, core.PolicyDecision{Decision: core.PolicyDeny, Reason: "parse request failed"}, core.VerificationResult{}, core.CacheOutcomeBypass, 0, nil)
	_ = p.adapter.SerializeError(w, req, http.StatusBadRequest, err.Error())
}

func (p *Proxy) record(ctx context.Context, req *core.PackageRequest, decision core.PolicyDecision, verification core.VerificationResult, cacheOutcome core.CacheOutcome, upstreamDuration time.Duration, artifact *core.Artifact) {
	_, span := otel.Tracer(otelpkg.TracerName).Start(ctx, "audit.record")
	defer span.End()
	if req != nil {
		span.SetAttributes(packageAttrs(*req)...)
	}
	span.SetAttributes(
		attribute.String("vouch.decision", string(decision.Decision)),
		attribute.String("vouch.cache.outcome", string(cacheOutcome)),
	)

	logState := proxyRequestLogFromContext(ctx)
	if logState != nil {
		logState.observe(req, decision, verification, cacheOutcome, upstreamDuration)
	}
	p.metrics.RecordVerificationOutcome(*req, normalizeVerificationResult(verification))
	p.metrics.RecordCacheOutcome(*req, cacheOutcome)
	entry := audit.Entry{
		ID:             newID(),
		ServedAt:       p.now(),
		ClientIdentity: clientIdentity(ctx),
		Method:         req.Method,
		Ecosystem:      req.Ecosystem,
		Package:        req.Name,
		Version:        req.Version,
		RequestKind:    req.Kind,
		PolicyDecision: decision.Decision,
		PolicyReason:   decision.Reason,
		Verification:   verification,
		CacheOutcome:   cacheOutcome,
		UpstreamMS:     upstreamDuration.Milliseconds(),
	}
	if entry.PolicyDecision == "" {
		entry.PolicyDecision = core.PolicyAllow
	}
	if artifact != nil {
		entry.ArtifactSHA256 = artifact.SHA256
		entry.NativeDigest = artifact.NativeDigest
	}
	// Defer the actual audit write to the deferred completion in ServeHTTP
	// so the HTTP status served (200/206/304/4xx) can be attached. When
	// there is no request-scoped log state (rare; called outside ServeHTTP
	// in a test, or future code path), fall back to writing immediately so
	// we don't silently drop entries.
	if logState != nil {
		logState.pendingEntry = &entry
		return
	}
	if err := p.audit.Record(ctx, entry); err != nil {
		p.logger.Error("audit record failed", "error", err)
	}
}

// flushAudit writes the pending audit entry collected during request
// processing, attaching the HTTP status code captured by the response
// writer wrapper. Called from ServeHTTP's deferred completion exactly
// once per request.
func (p *Proxy) flushAudit(ctx context.Context, logState *proxyRequestLog, statusCode int) {
	if logState == nil || logState.pendingEntry == nil {
		return
	}
	entry := *logState.pendingEntry
	logState.pendingEntry = nil
	if statusCode == 0 {
		statusCode = http.StatusOK
	}
	entry.StatusCode = statusCode
	if err := p.audit.Record(ctx, entry); err != nil {
		p.logger.Error("audit record failed", "error", err)
	}
}

func defaultVerificationResult() core.VerificationResult {
	return core.VerificationResult{
		Hash:       core.VerificationNotRequired,
		Provenance: core.VerificationNotRequired,
	}
}

func newID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// clientIdentityContextKey is the context key under which ServeHTTP
// stuffs the upstream auth-proxy's identity header value. clientIdentity
// reads it back when populating the audit record.
type clientIdentityContextKey struct{}

func clientIdentity(ctx context.Context) string {
	if ctx != nil {
		if v, ok := ctx.Value(clientIdentityContextKey{}).(string); ok && v != "" {
			return v
		}
	}
	return "anonymous"
}

// sanitiseClientIdentity bounds and cleans an upstream-supplied
// identity value before it lands in the audit log. Control bytes are
// dropped (log-injection guard); values are truncated to 256 chars to
// keep the audit_log row size predictable.
func sanitiseClientIdentity(v string) string {
	const maxLen = 256
	var b strings.Builder
	b.Grow(min(len(v), maxLen))
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			continue
		}
		// Check rune size BEFORE writing so the byte cap is exact:
		// a previous version checked b.Len() >= maxLen, which let a
		// 4-byte UTF-8 rune push the result up to 3 bytes over the
		// cap whenever b.Len() landed in [253, 255] before the write.
		rLen := utf8.RuneLen(r)
		if rLen < 0 {
			rLen = 1
		}
		if b.Len()+rLen > maxLen {
			break
		}
		b.WriteRune(r)
	}
	out := b.String()
	if out == "" {
		return "anonymous"
	}
	return out
}

type proxyRequestLogContextKey struct{}

type proxyRequestLog struct {
	ecosystem        string
	packageName      string
	version          string
	requestKind      core.RequestKind
	policyDecision   core.PolicyDecisionKind
	policyReason     string
	verification     core.VerificationResult
	cacheOutcome     core.CacheOutcome
	upstreamDuration time.Duration
	pendingEntry     *audit.Entry
}

func newProxyRequestLog(ecosystem string) *proxyRequestLog {
	return &proxyRequestLog{
		ecosystem:    ecosystem,
		requestKind:  core.RequestKindOther,
		verification: defaultVerificationResult(),
		cacheOutcome: core.CacheOutcomeBypass,
	}
}

func proxyRequestLogFromContext(ctx context.Context) *proxyRequestLog {
	logState, _ := ctx.Value(proxyRequestLogContextKey{}).(*proxyRequestLog)
	return logState
}

func (l *proxyRequestLog) observe(req *core.PackageRequest, decision core.PolicyDecision, verification core.VerificationResult, cacheOutcome core.CacheOutcome, upstreamDuration time.Duration) {
	if req != nil {
		l.ecosystem = req.Ecosystem
		l.packageName = req.Name
		l.version = req.Version
		l.requestKind = req.Kind
	}
	if l.ecosystem == "" {
		l.ecosystem = "unknown"
	}
	l.policyDecision = decision.Decision
	if l.policyDecision == "" {
		l.policyDecision = core.PolicyAllow
	}
	l.policyReason = decision.Reason
	l.verification = normalizeVerificationResult(verification)
	if cacheOutcome == "" {
		cacheOutcome = core.CacheOutcomeBypass
	}
	l.cacheOutcome = cacheOutcome
	l.upstreamDuration = upstreamDuration
}

func (l *proxyRequestLog) log(ctx context.Context, logger *slog.Logger, statusCode int, requestDuration time.Duration) {
	if l.policyDecision == "" {
		l.policyDecision = core.PolicyAllow
	}
	if l.ecosystem == "" {
		l.ecosystem = "unknown"
	}
	l.verification = normalizeVerificationResult(l.verification)
	if l.cacheOutcome == "" {
		l.cacheOutcome = core.CacheOutcomeBypass
	}

	logger.LogAttrs(ctx, slog.LevelInfo, "proxy request completed",
		slog.String("ecosystem", l.ecosystem),
		slog.String("package", l.packageName),
		slog.String("version", l.version),
		slog.String("request_kind", string(l.requestKind)),
		slog.String("policy_decision", string(l.policyDecision)),
		slog.String("policy_reason", l.policyReason),
		slog.Group("verification_result",
			slog.String("hash", string(l.verification.Hash)),
			slog.String("provenance", string(l.verification.Provenance)),
			slog.Bool("trust_downgraded", l.verification.TrustDowngraded),
			slog.String("signer_identity", l.verification.SignerIdentity),
			slog.String("subject_digest", l.verification.SubjectDigest),
			slog.String("failure_reason", l.verification.FailureReason),
		),
		slog.String("cache_outcome", string(l.cacheOutcome)),
		slog.Int64("upstream_ms", l.upstreamDuration.Milliseconds()),
		slog.Int("status_code", statusCode),
		slog.Int64("request_ms", requestDuration.Milliseconds()),
	)
}

func normalizeVerificationResult(result core.VerificationResult) core.VerificationResult {
	if result.Hash == "" && result.Provenance == "" &&
		!result.TrustDowngraded && result.SignerIdentity == "" && result.SubjectDigest == "" && result.FailureReason == "" {
		return defaultVerificationResult()
	}
	return result
}

type statusTrackingResponseWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusTrackingResponseWriter) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusTrackingResponseWriter) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(body)
}

func (w *statusTrackingResponseWriter) statusCode() int {
	if w.status == 0 {
		return http.StatusOK
	}
	return w.status
}

func (w *statusTrackingResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}
