package metrics

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/timreynolds/vouch/internal/core"
)

func TestNewRegistersMetrics(t *testing.T) {
	registry := prometheus.NewRegistry()
	appMetrics, err := New(registry)
	if err != nil {
		t.Fatal(err)
	}

	req := core.PackageRequest{
		Ecosystem: "npm",
		Kind:      core.RequestKindMetadata,
		Method:    "GET",
	}
	appMetrics.RecordRequest(req, 200, time.Millisecond)
	appMetrics.RecordPolicyDecision(req, "pre_fetch", core.PolicyDecision{Decision: core.PolicyAllow, Reason: "test"})
	appMetrics.RecordVerificationOutcome(req, core.VerificationResult{
		Hash:       core.VerificationNotRequired,
		Provenance: core.VerificationNotRequired,
	})
	appMetrics.RecordCacheOutcome(req, core.CacheOutcomeBypass)
	appMetrics.RecordUpstreamLatency(req, "200", time.Millisecond)

	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, family := range families {
		names[family.GetName()] = true
	}

	for _, name := range []string{
		"vouch_requests_total",
		"vouch_policy_decisions_total",
		"vouch_verification_outcomes_total",
		"vouch_cache_outcomes_total",
		"vouch_upstream_latency_seconds",
		"vouch_response_latency_seconds",
	} {
		if !names[name] {
			t.Fatalf("metric %q was not registered", name)
		}
	}
}

// TestLabelValueTruncation pins the cardinality safety net on free-form
// label values. Without it a custom CEL bundle that templates the
// package name (or any other unbounded data) into its `reason`
// expression would let Prometheus's cardinality grow unbounded — once
// past a few thousand unique label sets the time series database
// degrades. Truncating to 200 bytes keeps the existing default-bundle
// reasons untouched (longest is "package age satisfies cooldown",
// ~30 chars) while clamping anything pathological.
func TestLabelValueTruncation(t *testing.T) {
	if got := labelValue("", "fallback"); got != "fallback" {
		t.Fatalf("empty value should yield fallback, got %q", got)
	}
	short := "package age is below cooldown"
	if got := labelValue(short, "fallback"); got != short {
		t.Fatalf("short value should pass through, got %q", got)
	}
	long := ""
	for i := 0; i < 5000; i++ {
		long += "x"
	}
	got := labelValue(long, "fallback")
	if len(got) != maxLabelLength {
		t.Fatalf("long value length = %d, want %d", len(got), maxLabelLength)
	}
}

func TestMetricsPrime(t *testing.T) {
	registry := prometheus.NewRegistry()
	appMetrics, err := New(registry)
	if err != nil {
		t.Fatal(err)
	}

	appMetrics.Prime([]string{"npm", "pypi"}, "postgres")

	server := httptest.NewServer(appMetrics.Handler())
	defer server.Close()

	resp, err := server.Client().Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	body := string(bodyBytes)

	expected := []string{
		`vouch_upstream_dedup_total{ecosystem="npm",kind="blob"} 0`,
		`vouch_upstream_dedup_total{ecosystem="npm",kind="metadata"} 0`,
		`vouch_upstream_dedup_total{ecosystem="pypi",kind="blob"} 0`,
		`vouch_upstream_dedup_total{ecosystem="pypi",kind="metadata"} 0`,
		`vouch_audit_dropped_total{driver="postgres"} 0`,
		// audit_pruned_total must also be primed: the README lists it
		// alongside audit_dropped_total, and dashboards graphing both
		// would otherwise see this one as missing until the pruner runs.
		`vouch_audit_pruned_total{driver="postgres"} 0`,
	}
	for _, line := range expected {
		if !strings.Contains(body, line) {
			t.Errorf("metrics output missing line %q\nfull body:\n%s", line, body)
		}
	}
}

func TestMetricsSetBuildInfo(t *testing.T) {
	appMetrics, err := New(nil)
	if err != nil {
		t.Fatal(err)
	}
	appMetrics.SetBuildInfo("go1.26.3", "abcdef1234567890")

	server := httptest.NewServer(appMetrics.Handler())
	defer server.Close()

	resp, err := server.Client().Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	want := `vouch_build_info{go="go1.26.3",revision="abcdef1234567890"} 1`
	if !strings.Contains(string(body), want) {
		t.Errorf("metrics output missing %q\nfull body:\n%s", want, body)
	}

	// Last-write-wins: changing the revision should replace, not append.
	appMetrics.SetBuildInfo("go1.26.3", "newer")
	resp2, err := server.Client().Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	body2, err := io.ReadAll(resp2.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body2), `vouch_build_info{go="go1.26.3",revision="newer"} 1`) {
		t.Errorf("expected updated build_info; body:\n%s", body2)
	}
	if strings.Contains(string(body2), `revision="abcdef1234567890"`) {
		t.Errorf("expected old build_info to be replaced; body still has it:\n%s", body2)
	}
}
