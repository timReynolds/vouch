package maven

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestLookupPublishTime_RefusesCrossHostRedirect pins the SSRF guard
// on the side-channel publish-time client: a malicious search.maven.org
// response (or any same-position upstream) must not be able to 301 the
// lookup to an attacker-controlled host and have vouch parse a
// fabricated Last-Modified from it. The redirect is refused and the
// caller surfaces ok=false (fallback handles its own retry).
func TestLookupPublishTime_RefusesCrossHostRedirect(t *testing.T) {
	t.Parallel()
	// "Evil" host serves a JSON doc with a fake timestamp. The test
	// asserts it is never reached.
	var evilHits int
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHits++
		_, _ = io.WriteString(w, `{"response":{"docs":[{"timestamp":1577836800000}]}}`)
	}))
	defer evil.Close()

	// Search redirects across hosts. The client must refuse.
	search := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+r.URL.Path+"?"+r.URL.RawQuery, http.StatusFound)
	}))
	defer search.Close()

	// HEAD fallback must also miss so we can assert ok=false. (When
	// search refuses to follow, fetchPublishTime falls back to HEAD.)
	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer central.Close()

	a := newAdapterWithCentral("/maven/", search.URL, central.URL)
	_, ok, err := a.LookupPublishTime(context.Background(), "org.slf4j:slf4j-api", "1.7.36")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ok {
		t.Fatal("expected ok=false when search redirect is refused and fallback misses")
	}
	if evilHits != 0 {
		t.Fatalf("evil host was reached %d times (SSRF guard failed)", evilHits)
	}
}

func TestLookupPublishTime_Success(t *testing.T) {
	t.Parallel()
	const publishMillis int64 = 1714564496000 // 2024-05-01T11:54:56Z
	var observedQuery string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/select" {
			http.NotFound(w, r)
			return
		}
		observedQuery = r.URL.RawQuery
		body := fmt.Sprintf(`{"response":{"docs":[{"timestamp":%d}]}}`, publishMillis)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}))
	defer server.Close()

	a := newAdapterWithAPI("/maven/", server.URL)
	got, ok, err := a.LookupPublishTime(context.Background(), "org.slf4j:slf4j-api", "2.0.13")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !ok {
		t.Fatal("expected ok=true")
	}
	if want := time.UnixMilli(publishMillis).UTC(); !got.Equal(want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	// The query string must encode the AND clauses (escaping spaces and the
	// colon) and request the gav core / json formatter.
	values, err := url.ParseQuery(observedQuery)
	if err != nil {
		t.Fatalf("parse query: %v", err)
	}
	if got := values.Get("q"); got != "g:org.slf4j AND a:slf4j-api AND v:2.0.13" {
		t.Fatalf("q = %q", got)
	}
	if values.Get("core") != "gav" {
		t.Fatalf("core = %q", values.Get("core"))
	}
	if values.Get("rows") != "1" {
		t.Fatalf("rows = %q", values.Get("rows"))
	}
	if values.Get("wt") != "json" {
		t.Fatalf("wt = %q", values.Get("wt"))
	}
}

func TestLookupPublishTime_404(t *testing.T) {
	t.Parallel()
	search := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer search.Close()
	// Fallback also 404s — the lookup must report ok=false rather than
	// crashing or treating the absent artifact as published.
	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer central.Close()

	a := newAdapterWithCentral("/maven/", search.URL, central.URL)
	_, ok, err := a.LookupPublishTime(context.Background(), "org.slf4j:slf4j-api", "2.0.13")
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if ok {
		t.Fatal("expected ok=false when both search and HEAD fallback miss")
	}
}

// TestLookupPublishTime_SearchErrorFallsBackToHead pins the reliability
// fix: when search.maven.org returns 5xx (or any non-2xx that isn't 200
// with parseable JSON), the lookup MUST consult the HEAD fallback rather
// than denying the artifact with "publish time unknown". Without this,
// transient search-API failures would 403 long-published Maven JARs
// under the default allow_unknown_publish_time=false config.
func TestLookupPublishTime_SearchErrorFallsBackToHead(t *testing.T) {
	t.Parallel()
	search := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
	}))
	defer search.Close()

	// Fallback HEAD serves a known Last-Modified — the lookup must
	// return ok=true with that timestamp.
	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			t.Errorf("fallback expected HEAD, got %s", r.Method)
		}
		w.Header().Set("Last-Modified", "Tue, 08 Feb 2022 13:33:50 GMT")
		w.WriteHeader(http.StatusOK)
	}))
	defer central.Close()

	a := newAdapterWithCentral("/maven/", search.URL, central.URL)
	got, ok, err := a.LookupPublishTime(context.Background(), "org.slf4j:slf4j-api", "1.7.36")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !ok {
		t.Fatal("expected ok=true via HEAD fallback when search returns 5xx")
	}
	want := time.Date(2022, 2, 8, 13, 33, 50, 0, time.UTC)
	if !got.Equal(want) {
		t.Fatalf("publish time = %v, want %v", got, want)
	}
}

// TestLookupPublishTime_SearchNetworkErrorFallsBack covers the
// transport-error branch: if the search API host is unreachable
// entirely (connection refused / DNS / context cancelled before any
// response), the lookup still consults the HEAD fallback.
func TestLookupPublishTime_SearchNetworkErrorFallsBack(t *testing.T) {
	t.Parallel()
	// httptest.NewUnstartedServer gives us a URL pointing nowhere — Do()
	// surfaces a transport error, exercising the err != nil branch.
	dead := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	deadURL := "http://" + dead.Listener.Addr().String()
	_ = dead.Listener.Close()

	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Last-Modified", "Wed, 01 Jan 2020 00:00:00 GMT")
		w.WriteHeader(http.StatusOK)
	}))
	defer central.Close()

	a := newAdapterWithCentral("/maven/", deadURL, central.URL)
	_, ok, err := a.LookupPublishTime(context.Background(), "org.slf4j:slf4j-api", "1.7.36")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !ok {
		t.Fatal("expected ok=true via HEAD fallback when search transport fails")
	}
}

func TestLookupPublishTime_MalformedBody(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{not-json`)
	}))
	defer server.Close()

	a := newAdapterWithAPI("/maven/", server.URL)
	_, ok, err := a.LookupPublishTime(context.Background(), "org.slf4j:slf4j-api", "2.0.13")
	if err == nil {
		t.Fatal("expected parse error")
	}
	if ok {
		t.Fatal("expected ok=false")
	}
}

func TestLookupPublishTime_NoDocs(t *testing.T) {
	t.Parallel()
	search := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"response":{"docs":[]}}`)
	}))
	defer search.Close()
	// Point the fallback at a 404 server so the test stays hermetic.
	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer central.Close()

	a := newAdapterWithCentral("/maven/", search.URL, central.URL)
	_, ok, err := a.LookupPublishTime(context.Background(), "org.slf4j:slf4j-api", "9.9.9")
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if ok {
		t.Fatal("expected ok=false when response has no docs and fallback misses")
	}
}

func TestLookupPublishTime_MissingColon(t *testing.T) {
	t.Parallel()
	// Should not even hit the upstream; the malformed name fails fast.
	var hits int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
	}))
	defer server.Close()

	a := newAdapterWithAPI("/maven/", server.URL)
	_, ok, err := a.LookupPublishTime(context.Background(), "no-colon", "1.0.0")
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if ok {
		t.Fatal("expected ok=false for malformed name")
	}
	if got := atomic.LoadInt32(&hits); got != 0 {
		t.Fatalf("unexpected upstream hit (%d)", got)
	}
}

func TestLookupPublishTime_Cached(t *testing.T) {
	t.Parallel()
	var hits int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = io.WriteString(w, `{"response":{"docs":[{"timestamp":1714564496000}]}}`)
	}))
	defer server.Close()

	a := newAdapterWithAPI("/maven/", server.URL)
	for i := 0; i < 3; i++ {
		_, ok, err := a.LookupPublishTime(context.Background(), "org.slf4j:slf4j-api", "2.0.13")
		if err != nil || !ok {
			t.Fatalf("call %d: ok=%v err=%v", i, ok, err)
		}
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("upstream hit %d times, want 1", got)
	}
}

// TestLookupPublishTime_ConcurrentDedup proves the singleflight wrap
// around the cache-miss path: N concurrent cold lookups for the same
// (name, version) coalesce to exactly one upstream call.
func TestLookupPublishTime_ConcurrentDedup(t *testing.T) {
	t.Parallel()
	var hits int32
	// Slow handler so all goroutines pile up at the singleflight gate
	// before the first call returns.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		time.Sleep(100 * time.Millisecond)
		_, _ = io.WriteString(w, `{"response":{"docs":[{"timestamp":1714564496000}]}}`)
	}))
	defer server.Close()

	a := newAdapterWithAPI("/maven/", server.URL)

	var wg sync.WaitGroup
	const callers = 8
	wg.Add(callers)
	for i := 0; i < callers; i++ {
		go func() {
			defer wg.Done()
			_, ok, err := a.LookupPublishTime(context.Background(), "org.slf4j:slf4j-api", "2.0.13")
			if err != nil || !ok {
				t.Errorf("concurrent caller: ok=%v err=%v", ok, err)
			}
		}()
	}
	wg.Wait()

	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("upstream hit %d times under %d concurrent lookups, want 1", got, callers)
	}
}

// TestLookupPublishTime_FallbackToLastModified verifies that when the
// solrsearch query returns zero docs, the adapter HEADs the artifact on
// Maven Central and parses the Last-Modified header.
func TestLookupPublishTime_FallbackToLastModified(t *testing.T) {
	t.Parallel()
	const lastModified = "Tue, 26 Aug 2025 05:10:17 GMT"
	want, err := http.ParseTime(lastModified)
	if err != nil {
		t.Fatalf("seed parse: %v", err)
	}
	want = want.UTC()

	search := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"response":{"docs":[]}}`)
	}))
	defer search.Close()

	const wantPath = "/jakarta/mail/jakarta.mail-api/2.1.4/jakarta.mail-api-2.1.4.jar"
	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			t.Errorf("central got method %q, want HEAD", r.Method)
		}
		if r.URL.Path != wantPath {
			t.Errorf("central got path %q, want %q", r.URL.Path, wantPath)
		}
		w.Header().Set("Last-Modified", lastModified)
		w.WriteHeader(http.StatusOK)
	}))
	defer central.Close()

	a := newAdapterWithCentral("/maven/", search.URL, central.URL)
	got, ok, err := a.LookupPublishTime(context.Background(), "jakarta.mail:jakarta.mail-api", "2.1.4")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !ok {
		t.Fatal("expected ok=true from Last-Modified fallback")
	}
	if !got.Equal(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got.Location() != time.UTC {
		t.Fatalf("fallback returned non-UTC time: %v", got.Location())
	}
}

// TestLookupPublishTime_FallbackHeadMissing covers the artifact-not-on-CDN
// path: search has no docs and the HEAD fallback 404s. The adapter must
// return ok=false without surfacing an error.
func TestLookupPublishTime_FallbackHeadMissing(t *testing.T) {
	t.Parallel()
	search := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"response":{"docs":[]}}`)
	}))
	defer search.Close()

	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer central.Close()

	a := newAdapterWithCentral("/maven/", search.URL, central.URL)
	_, ok, err := a.LookupPublishTime(context.Background(), "jakarta.mail:jakarta.mail-api", "2.1.4")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ok {
		t.Fatal("expected ok=false when fallback HEAD 404s")
	}
}

// TestLookupPublishTime_FallbackMissingHeader covers a successful HEAD that
// omits the Last-Modified header — the adapter must not synthesize a time
// and must not error.
func TestLookupPublishTime_FallbackMissingHeader(t *testing.T) {
	t.Parallel()
	search := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"response":{"docs":[]}}`)
	}))
	defer search.Close()

	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// No Last-Modified header.
		w.WriteHeader(http.StatusOK)
	}))
	defer central.Close()

	a := newAdapterWithCentral("/maven/", search.URL, central.URL)
	_, ok, err := a.LookupPublishTime(context.Background(), "jakarta.mail:jakarta.mail-api", "2.1.4")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ok {
		t.Fatal("expected ok=false when fallback HEAD omits Last-Modified")
	}
}

// TestLookupPublishTime_FallbackMalformedHeader exercises the parse-error
// surface: a bogus Last-Modified value must surface as an error rather than
// be silently swallowed.
func TestLookupPublishTime_FallbackMalformedHeader(t *testing.T) {
	t.Parallel()
	search := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"response":{"docs":[]}}`)
	}))
	defer search.Close()

	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Last-Modified", "not a real date")
		w.WriteHeader(http.StatusOK)
	}))
	defer central.Close()

	a := newAdapterWithCentral("/maven/", search.URL, central.URL)
	_, ok, err := a.LookupPublishTime(context.Background(), "jakarta.mail:jakarta.mail-api", "2.1.4")
	if err == nil {
		t.Fatal("expected parse error for malformed Last-Modified")
	}
	if ok {
		t.Fatal("expected ok=false on parse error")
	}
}

// TestLookupPublishTime_SearchSuccessSkipsFallback is a regression guard
// against the fallback firing on the happy path. When the search query
// returns a doc, the HEAD must not be called.
func TestLookupPublishTime_SearchSuccessSkipsFallback(t *testing.T) {
	t.Parallel()
	search := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"response":{"docs":[{"timestamp":1714564496000}]}}`)
	}))
	defer search.Close()

	var centralHits int32
	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&centralHits, 1)
		w.Header().Set("Last-Modified", "Tue, 26 Aug 2025 05:10:17 GMT")
		w.WriteHeader(http.StatusOK)
	}))
	defer central.Close()

	a := newAdapterWithCentral("/maven/", search.URL, central.URL)
	_, ok, err := a.LookupPublishTime(context.Background(), "org.slf4j:slf4j-api", "2.0.13")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !ok {
		t.Fatal("expected ok=true from search hit")
	}
	if got := atomic.LoadInt32(&centralHits); got != 0 {
		t.Fatalf("central HEAD called %d times on search hit, want 0", got)
	}
}

// TestLookupPublishTime_FallbackCacheHit verifies the fallback's success
// result populates the publishTimeCache so a second lookup is served from
// memory without re-HEADing.
func TestLookupPublishTime_FallbackCacheHit(t *testing.T) {
	t.Parallel()
	search := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"response":{"docs":[]}}`)
	}))
	defer search.Close()

	var centralHits int32
	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&centralHits, 1)
		w.Header().Set("Last-Modified", "Tue, 26 Aug 2025 05:10:17 GMT")
		w.WriteHeader(http.StatusOK)
	}))
	defer central.Close()

	a := newAdapterWithCentral("/maven/", search.URL, central.URL)
	for i := 0; i < 3; i++ {
		_, ok, err := a.LookupPublishTime(context.Background(), "jakarta.mail:jakarta.mail-api", "2.1.4")
		if err != nil || !ok {
			t.Fatalf("call %d: ok=%v err=%v", i, ok, err)
		}
	}
	if got := atomic.LoadInt32(&centralHits); got != 1 {
		t.Fatalf("central HEAD hit %d times across 3 lookups, want 1 (cache miss only)", got)
	}
}
