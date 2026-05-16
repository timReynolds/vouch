package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/timreynolds/vouch/internal/audit"
	"github.com/timreynolds/vouch/internal/core"
	"github.com/timreynolds/vouch/internal/ecosystem"
	metricspkg "github.com/timreynolds/vouch/internal/metrics"
	"github.com/timreynolds/vouch/internal/policy"
	"github.com/timreynolds/vouch/internal/upstream"
)

// fakeAdapter is a minimal Adapter that returns a constant metadata body and
// reports no PublishedAt, so the distributionMetadata fallback path runs.
type fakeAdapter struct {
	// lookupCalls is incremented every time the proxy invokes the
	// PublishTimeSource path. Tests assert on it.
	lookupCalls int
	// returnTime is what LookupPublishTime should yield (when ok=true).
	returnTime time.Time
	// returnOK toggles between the "publish time resolved" path and the
	// "still unknown" fallthrough.
	returnOK bool
	// returnErr lets tests cover the error-logged-and-swallowed branch.
	returnErr error
}

func (a *fakeAdapter) Name() string { return "fake" }

func (a *fakeAdapter) ParseRequest(r *http.Request) (*core.PackageRequest, error) {
	return &core.PackageRequest{
		Ecosystem: a.Name(),
		Name:      "pkg",
		Version:   "1.0.0",
		Kind:      core.RequestKindBlob,
		Method:    r.Method,
		Path:      r.URL.Path,
	}, nil
}

func (a *fakeAdapter) UpstreamPath(req core.PackageRequest) (string, error) {
	return "metadata", nil
}

func (a *fakeAdapter) MetadataRequest(req core.PackageRequest) (*core.PackageRequest, error) {
	return &core.PackageRequest{
		Ecosystem: a.Name(),
		Name:      req.Name,
		Version:   req.Version,
		Kind:      core.RequestKindMetadata,
		Method:    http.MethodGet,
		Path:      "/metadata",
	}, nil
}

func (a *fakeAdapter) DistributionMetadata(metadataBody []byte, req core.PackageRequest) (ecosystem.DistributionMetadata, error) {
	// Primary metadata format omits PublishedAt — same shape as the maven,
	// rubygems, and crates adapters today.
	return ecosystem.DistributionMetadata{NativeDigest: "sha256:abc"}, nil
}

func (a *fakeAdapter) RewriteMetadata(*core.Artifact, string) error { return nil }
func (a *fakeAdapter) SerializeResponse(http.ResponseWriter, *http.Request, *core.Artifact) error {
	return nil
}
func (a *fakeAdapter) SerializeError(http.ResponseWriter, *core.PackageRequest, int, string) error {
	return nil
}

func (a *fakeAdapter) LookupPublishTime(ctx context.Context, name, version string) (time.Time, bool, error) {
	a.lookupCalls++
	if a.returnErr != nil {
		return time.Time{}, false, a.returnErr
	}
	return a.returnTime, a.returnOK, nil
}

// bareFakeAdapter intentionally omits PublishTimeSource so we can verify the
// call site behaves identically to the pre-change world when the adapter
// doesn't implement the optional capability.
type bareFakeAdapter struct{}

func (a *bareFakeAdapter) Name() string { return "bare" }
func (a *bareFakeAdapter) ParseRequest(r *http.Request) (*core.PackageRequest, error) {
	return &core.PackageRequest{Ecosystem: a.Name(), Name: "pkg", Version: "1.0.0", Kind: core.RequestKindBlob, Method: r.Method, Path: r.URL.Path}, nil
}
func (a *bareFakeAdapter) UpstreamPath(core.PackageRequest) (string, error) {
	return "metadata", nil
}
func (a *bareFakeAdapter) MetadataRequest(req core.PackageRequest) (*core.PackageRequest, error) {
	return &core.PackageRequest{Ecosystem: a.Name(), Name: req.Name, Version: req.Version, Kind: core.RequestKindMetadata, Method: http.MethodGet, Path: "/metadata"}, nil
}
func (a *bareFakeAdapter) DistributionMetadata([]byte, core.PackageRequest) (ecosystem.DistributionMetadata, error) {
	return ecosystem.DistributionMetadata{NativeDigest: "sha256:abc"}, nil
}
func (a *bareFakeAdapter) RewriteMetadata(*core.Artifact, string) error { return nil }
func (a *bareFakeAdapter) SerializeResponse(http.ResponseWriter, *http.Request, *core.Artifact) error {
	return nil
}
func (a *bareFakeAdapter) SerializeError(http.ResponseWriter, *core.PackageRequest, int, string) error {
	return nil
}

func newFallbackTestProxy(t *testing.T, upstreamURL string, adapter ecosystem.Adapter) *Proxy {
	t.Helper()
	upstreamClient, err := upstream.NewClient(upstreamURL, upstreamServerClient())
	if err != nil {
		t.Fatal(err)
	}
	appMetrics, err := metricspkg.New(nil)
	if err != nil {
		t.Fatalf("metrics: %v", err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	proxy, err := NewProxy(ProxyConfig{
		Adapter:  adapter,
		Upstream: upstreamClient,
		Policy: policy.NewEngine(policy.EngineConfig{
			CooldownDays: 0,
		}, defaultTestEvaluator(t)),
		Audit:     audit.NewNoopRecorder(),
		PublicURL: "http://proxy.test",
		Logger:    logger,
		Metrics:   appMetrics,
	})
	if err != nil {
		t.Fatal(err)
	}
	return proxy
}

func TestDistributionMetadataPublishTimeFallback_OK(t *testing.T) {
	upstreamServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = io.WriteString(w, "ignored body")
	}))
	defer upstreamServer.Close()

	want := time.Date(2026, 4, 1, 12, 34, 56, 0, time.UTC)
	adapter := &fakeAdapter{returnOK: true, returnTime: want}
	proxy := newFallbackTestProxy(t, upstreamServer.URL, adapter)

	got, _ := proxy.distributionMetadata(context.Background(), core.PackageRequest{
		Ecosystem: "fake",
		Name:      "pkg",
		Version:   "1.0.0",
		Kind:      core.RequestKindBlob,
	})
	if adapter.lookupCalls != 1 {
		t.Fatalf("LookupPublishTime called %d times, want 1", adapter.lookupCalls)
	}
	if got.PublishedAt == nil || !got.PublishedAt.Equal(want) {
		t.Fatalf("PublishedAt = %v, want %v", got.PublishedAt, want)
	}
}

func TestDistributionMetadataPublishTimeFallback_NotOK_LeavesNil(t *testing.T) {
	upstreamServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ignored body")
	}))
	defer upstreamServer.Close()

	adapter := &fakeAdapter{returnOK: false}
	proxy := newFallbackTestProxy(t, upstreamServer.URL, adapter)

	got, _ := proxy.distributionMetadata(context.Background(), core.PackageRequest{
		Ecosystem: "fake",
		Name:      "pkg",
		Version:   "1.0.0",
		Kind:      core.RequestKindBlob,
	})
	if adapter.lookupCalls != 1 {
		t.Fatalf("LookupPublishTime called %d times, want 1", adapter.lookupCalls)
	}
	if got.PublishedAt != nil {
		t.Fatalf("PublishedAt = %v, want nil", got.PublishedAt)
	}
}

func TestDistributionMetadataPublishTimeFallback_ErrorLogged(t *testing.T) {
	upstreamServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ignored body")
	}))
	defer upstreamServer.Close()

	adapter := &fakeAdapter{returnErr: errors.New("boom")}
	proxy := newFallbackTestProxy(t, upstreamServer.URL, adapter)

	got, _ := proxy.distributionMetadata(context.Background(), core.PackageRequest{
		Ecosystem: "fake",
		Name:      "pkg",
		Version:   "1.0.0",
		Kind:      core.RequestKindBlob,
	})
	if adapter.lookupCalls != 1 {
		t.Fatalf("LookupPublishTime called %d times, want 1", adapter.lookupCalls)
	}
	if got.PublishedAt != nil {
		t.Fatalf("PublishedAt = %v, want nil on error", got.PublishedAt)
	}
}

func TestDistributionMetadataPublishTimeFallback_AdapterWithoutCapability(t *testing.T) {
	upstreamServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ignored body")
	}))
	defer upstreamServer.Close()

	adapter := &bareFakeAdapter{}
	proxy := newFallbackTestProxy(t, upstreamServer.URL, adapter)

	got, _ := proxy.distributionMetadata(context.Background(), core.PackageRequest{
		Ecosystem: "bare",
		Name:      "pkg",
		Version:   "1.0.0",
		Kind:      core.RequestKindBlob,
	})
	if got.PublishedAt != nil {
		t.Fatalf("PublishedAt = %v, want nil — adapter has no PublishTimeSource", got.PublishedAt)
	}
}
