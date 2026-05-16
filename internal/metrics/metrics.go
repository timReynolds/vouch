package metrics

import (
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/timreynolds/vouch/internal/core"
)

const namespace = "vouch"

type Metrics struct {
	registry *prometheus.Registry

	requestsTotal        *prometheus.CounterVec
	policyDecisionsTotal *prometheus.CounterVec
	verificationTotal    *prometheus.CounterVec
	cacheOutcomesTotal   *prometheus.CounterVec
	upstreamLatency      *prometheus.HistogramVec
	responseLatency      *prometheus.HistogramVec
	upstreamDedupTotal   *prometheus.CounterVec
	auditDroppedTotal    *prometheus.CounterVec
	auditPrunedTotal     *prometheus.CounterVec
	buildInfo            *prometheus.GaugeVec
}

func New(registry *prometheus.Registry) (*Metrics, error) {
	if registry == nil {
		registry = prometheus.NewRegistry()
	}

	metrics := &Metrics{
		registry: registry,
		requestsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace,
			Name:      "requests_total",
			Help:      "Total proxied requests by method, ecosystem, request kind, and response status.",
		}, []string{"ecosystem", "kind", "method", "status_code"}),
		policyDecisionsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace,
			Name:      "policy_decisions_total",
			Help:      "Total policy decisions by phase, decision, and reason.",
		}, []string{"ecosystem", "kind", "phase", "decision", "reason"}),
		verificationTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace,
			Name:      "verification_outcomes_total",
			Help:      "Total verification outcomes by verification type and status.",
		}, []string{"ecosystem", "kind", "verification", "status"}),
		cacheOutcomesTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace,
			Name:      "cache_outcomes_total",
			Help:      "Total cache outcomes by ecosystem and request kind.",
		}, []string{"ecosystem", "kind", "outcome"}),
		upstreamLatency: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: namespace,
			Name:      "upstream_latency_seconds",
			Help:      "Latency of upstream registry fetches.",
			Buckets:   prometheus.DefBuckets,
		}, []string{"ecosystem", "kind", "status"}),
		responseLatency: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: namespace,
			Name:      "response_latency_seconds",
			Help:      "End-to-end proxy response latency.",
			Buckets:   prometheus.DefBuckets,
		}, []string{"ecosystem", "kind", "method", "status_code"}),
		upstreamDedupTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace,
			Name:      "upstream_dedup_total",
			Help:      "Concurrent upstream fetches deduplicated via singleflight.",
		}, []string{"ecosystem", "kind"}),
		auditDroppedTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace,
			Name:      "audit_dropped_total",
			Help:      "Audit entries dropped because the async queue was full.",
		}, []string{"driver"}),
		auditPrunedTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace,
			Name:      "audit_pruned_total",
			Help:      "Audit log rows deleted by the retention pruner.",
		}, []string{"driver"}),
		buildInfo: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace,
			Name:      "build_info",
			Help:      "Build identity for the running vouch binary. Always 1; labels carry the value.",
		}, []string{"go", "revision"}),
	}

	if err := registry.Register(metrics.requestsTotal); err != nil {
		return nil, err
	}
	if err := registry.Register(metrics.policyDecisionsTotal); err != nil {
		return nil, err
	}
	if err := registry.Register(metrics.verificationTotal); err != nil {
		return nil, err
	}
	if err := registry.Register(metrics.cacheOutcomesTotal); err != nil {
		return nil, err
	}
	if err := registry.Register(metrics.upstreamLatency); err != nil {
		return nil, err
	}
	if err := registry.Register(metrics.responseLatency); err != nil {
		return nil, err
	}
	if err := registry.Register(metrics.upstreamDedupTotal); err != nil {
		return nil, err
	}
	if err := registry.Register(metrics.auditDroppedTotal); err != nil {
		return nil, err
	}
	if err := registry.Register(metrics.auditPrunedTotal); err != nil {
		return nil, err
	}
	if err := registry.Register(metrics.buildInfo); err != nil {
		return nil, err
	}

	return metrics, nil
}

// SetBuildInfo records the current Go runtime + VCS revision so the
// vouch_build_info Prometheus series carries the live binary's identity.
// Safe to call multiple times — last write wins. Labels are stable so
// alert rules can target build_info{revision="..."} == 1.
func (m *Metrics) SetBuildInfo(goVersion, revision string) {
	if m == nil {
		return
	}
	m.buildInfo.Reset()
	m.buildInfo.WithLabelValues(goVersion, revision).Set(1)
}

// Prime materializes zero-valued labelsets for counters whose labels are not
// known until config has been parsed. Prometheus only emits labeled counters
// after WithLabelValues has been called, so dashboards and alerts that scrape
// these names at boot would otherwise see them as missing.
func (m *Metrics) Prime(ecosystems []string, auditDriver string) {
	if m == nil {
		return
	}
	for _, eco := range ecosystems {
		m.upstreamDedupTotal.WithLabelValues(eco, "metadata").Add(0)
		m.upstreamDedupTotal.WithLabelValues(eco, "blob").Add(0)
	}
	if auditDriver != "" {
		m.auditDroppedTotal.WithLabelValues(auditDriver).Add(0)
		// audit_pruned_total only fires after a prune pass has deleted
		// rows. Materialise the labelset at zero so dashboards can graph
		// it from boot, matching audit_dropped_total above.
		m.auditPrunedTotal.WithLabelValues(auditDriver).Add(0)
	}
}

// RecordAuditDropped increments the dropped-audit counter for the given
// driver. Called from AsyncRecorder.OnDrop.
func (m *Metrics) RecordAuditDropped(driver string) {
	if m == nil {
		return
	}
	m.auditDroppedTotal.WithLabelValues(driver).Inc()
}

// RecordAuditPruned bumps the pruned-row counter by rows for the given
// driver. Called by audit.Pruner after each successful prune pass.
func (m *Metrics) RecordAuditPruned(driver string, rows int64) {
	if m == nil || rows <= 0 {
		return
	}
	m.auditPrunedTotal.WithLabelValues(driver).Add(float64(rows))
}

// RecordUpstreamDedup increments the dedup counter for the given request
// kind ("metadata" or "blob"). Called when a singleflight Do reports a
// shared (i.e., waited-on-peer) result.
func (m *Metrics) RecordUpstreamDedup(req core.PackageRequest, kind string) {
	if m == nil {
		return
	}
	m.upstreamDedupTotal.WithLabelValues(req.Ecosystem, kind).Inc()
}

func (m *Metrics) Handler() http.Handler {
	if m == nil || m.registry == nil {
		return http.NotFoundHandler()
	}
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}

func (m *Metrics) RecordRequest(req core.PackageRequest, statusCode int, duration time.Duration) {
	if m == nil {
		return
	}
	status := strconv.Itoa(statusCode)
	m.requestsTotal.WithLabelValues(req.Ecosystem, string(req.Kind), req.Method, status).Inc()
	m.responseLatency.WithLabelValues(req.Ecosystem, string(req.Kind), req.Method, status).Observe(duration.Seconds())
}

func (m *Metrics) RecordPolicyDecision(req core.PackageRequest, phase string, decision core.PolicyDecision) {
	if m == nil {
		return
	}
	m.policyDecisionsTotal.WithLabelValues(req.Ecosystem, string(req.Kind), phase, string(decision.Decision), labelValue(decision.Reason, "none")).Inc()
}

func (m *Metrics) RecordVerificationOutcome(req core.PackageRequest, verification core.VerificationResult) {
	if m == nil {
		return
	}
	m.verificationTotal.WithLabelValues(req.Ecosystem, string(req.Kind), "hash", verificationStatus(verification.Hash)).Inc()
	m.verificationTotal.WithLabelValues(req.Ecosystem, string(req.Kind), "provenance", verificationStatus(verification.Provenance)).Inc()
}

func (m *Metrics) RecordCacheOutcome(req core.PackageRequest, outcome core.CacheOutcome) {
	if m == nil {
		return
	}
	m.cacheOutcomesTotal.WithLabelValues(req.Ecosystem, string(req.Kind), labelValue(string(outcome), "unknown")).Inc()
}

func (m *Metrics) RecordUpstreamLatency(req core.PackageRequest, status string, duration time.Duration) {
	if m == nil || duration <= 0 {
		return
	}
	m.upstreamLatency.WithLabelValues(req.Ecosystem, string(req.Kind), labelValue(status, "unknown")).Observe(duration.Seconds())
}

func verificationStatus(status core.VerificationStatus) string {
	return labelValue(string(status), string(core.VerificationNotRequired))
}

// maxLabelLength caps how many bytes of a free-form label value
// (currently just policy_decisions.reason) make it into a Prometheus
// label. Without this a custom CEL bundle that templates dynamic
// content into its reason expression — or a verifier that surfaces
// upstream-derived err.Error() strings — could blow up the metric's
// cardinality.
const maxLabelLength = 200

func labelValue(value, fallback string) string {
	if value == "" {
		return fallback
	}
	if len(value) > maxLabelLength {
		return value[:maxLabelLength]
	}
	return value
}
