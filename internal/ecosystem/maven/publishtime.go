package maven

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// defaultAPIBase is the Maven Central search API used as a side channel to
// resolve per-version publish times. The `maven-metadata.xml` document served
// as primary metadata does not include per-version timestamps.
const defaultAPIBase = "https://search.maven.org/solrsearch"

// defaultMavenCentralBase is the Maven Central artifact repository root used
// by the publish-time HEAD fallback when the solrsearch `gav` core has an
// indexing gap. The CDN's Last-Modified header on artifact files reflects the
// upload time.
const defaultMavenCentralBase = "https://repo1.maven.org/maven2"

const (
	publishTimeLookupTimeout = 10 * time.Second
	publishTimeMaxRedirects  = 3
	publishTimeCacheTTL      = time.Hour
)

type publishTimeCacheEntry struct {
	t          time.Time
	observedAt time.Time
}

// LookupPublishTime queries the Maven Central solrsearch API with the `gav`
// core, which exposes `timestamp` (millis since epoch) for an exact
// group:artifact:version coordinate. The `name` argument is the
// "group:artifact" pair carried in core.PackageRequest.Name.
func (a *Adapter) LookupPublishTime(ctx context.Context, name, version string) (time.Time, bool, error) {
	if name == "" || version == "" {
		return time.Time{}, false, nil
	}
	group, artifact, ok := strings.Cut(name, ":")
	if !ok || group == "" || artifact == "" {
		return time.Time{}, false, nil
	}
	key := name + "@" + version
	if cached, ok := a.publishTimeFromCache(key); ok {
		return cached, true, nil
	}

	// Collapse concurrent identical lookups so a cold cache + N
	// concurrent denials don't fire N parallel HTTP calls to
	// search.maven.org (which sometimes responds >5s and trips
	// the per-request timeout).
	v, err, _ := a.publishTimeSF.Do(key, func() (interface{}, error) {
		// Re-check cache under singleflight — a peer may have
		// populated it while we queued.
		if cached, ok := a.publishTimeFromCache(key); ok {
			return cached, nil
		}
		t, ok, err := a.fetchPublishTime(ctx, name, version)
		if err != nil {
			return nil, err
		}
		if !ok {
			return time.Time{}, nil
		}
		return t, nil
	})
	if err != nil {
		return time.Time{}, false, err
	}
	t, _ := v.(time.Time)
	if t.IsZero() {
		return time.Time{}, false, nil
	}
	return t, true, nil
}

func (a *Adapter) fetchPublishTime(ctx context.Context, name, version string) (time.Time, bool, error) {
	group, artifact, _ := strings.Cut(name, ":")
	apiBase := a.apiBase
	if apiBase == "" {
		apiBase = defaultAPIBase
	}
	q := fmt.Sprintf("g:%s AND a:%s AND v:%s", group, artifact, version)
	params := url.Values{}
	params.Set("q", q)
	params.Set("core", "gav")
	params.Set("rows", "1")
	params.Set("wt", "json")
	endpoint := apiBase + "/select?" + params.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return a.fallbackPublishTime(ctx, name, group, artifact, version)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "vouch/publishtime")

	resp, err := a.publishTimeClient().Do(req)
	if err != nil {
		// search.maven.org is flaky (timeouts, 5xx, rate limits) — fall
		// back to HEADing repo1.maven.org rather than denying a request
		// for an artifact that has been on Central for years just
		// because the search API is currently unreachable.
		return a.fallbackPublishTime(ctx, name, group, artifact, version)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Any non-2xx (404, 5xx, 429, ...) means search.maven.org can't
		// answer — try the HEAD fallback before giving up.
		return a.fallbackPublishTime(ctx, name, group, artifact, version)
	}

	var payload struct {
		Response struct {
			Docs []struct {
				Timestamp int64 `json:"timestamp"`
			} `json:"docs"`
		} `json:"response"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return time.Time{}, false, fmt.Errorf("decode maven search response: %w", err)
	}
	if len(payload.Response.Docs) == 0 {
		// search.maven.org's gav core has indexing gaps — fall back
		// to HEADing the artifact on repo1.maven.org and parsing its
		// Last-Modified header.
		return a.fallbackPublishTime(ctx, name, group, artifact, version)
	}
	doc := payload.Response.Docs[0]
	if doc.Timestamp == 0 {
		return time.Time{}, false, nil
	}
	t := time.UnixMilli(doc.Timestamp).UTC()
	a.cachePublishTime(name+"@"+version, t)
	return t, true, nil
}

// fallbackPublishTime HEADs the .jar artifact on Maven Central and parses the
// Last-Modified header. Used when the solrsearch `gav` core misses (zero docs
// or non-2xx). Successful results populate the publishTimeCache.
//
// HEAD failures (404, network error, missing header) intentionally return
// ok=false, nil so the caller falls through to the existing "publish time
// unknown" path. Only Last-Modified parse failures surface as errors.
//
// This method runs inside the singleflight wrap in LookupPublishTime, so
// concurrent callers share a single HEAD.
func (a *Adapter) fallbackPublishTime(ctx context.Context, name, group, artifact, version string) (time.Time, bool, error) {
	t, ok, err := a.fallbackPublishTimeFromHead(ctx, group, artifact, version)
	if err != nil {
		return time.Time{}, false, err
	}
	if !ok {
		return time.Time{}, false, nil
	}
	a.cachePublishTime(name+"@"+version, t)
	return t, true, nil
}

func (a *Adapter) fallbackPublishTimeFromHead(ctx context.Context, group, artifact, version string) (time.Time, bool, error) {
	centralBase := a.centralBase
	if centralBase == "" {
		centralBase = defaultMavenCentralBase
	}
	endpoint := fmt.Sprintf("%s/%s/%s/%s/%s-%s.jar",
		strings.TrimRight(centralBase, "/"),
		strings.ReplaceAll(group, ".", "/"),
		artifact,
		version,
		artifact,
		version,
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, endpoint, nil)
	if err != nil {
		return time.Time{}, false, nil
	}
	req.Header.Set("User-Agent", "vouch/publishtime-fallback")
	resp, err := a.publishTimeClient().Do(req)
	if err != nil {
		return time.Time{}, false, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return time.Time{}, false, nil
	}
	lm := resp.Header.Get("Last-Modified")
	if lm == "" {
		return time.Time{}, false, nil
	}
	t, err := http.ParseTime(lm)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("parse Last-Modified: %w", err)
	}
	return t.UTC(), true, nil
}

func (a *Adapter) publishTimeClient() *http.Client {
	a.httpOnce.Do(func() {
		a.httpClient = &http.Client{
			Timeout: publishTimeLookupTimeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= publishTimeMaxRedirects {
					return errors.New("maven search: too many redirects")
				}
				// Pin same-host redirects only. Without this a malicious
				// search.maven.org / repo1.maven.org response could 301
				// the lookup to an attacker-controlled URL and feed vouch
				// a fabricated Last-Modified, bypassing cooldown.
				if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
					return fmt.Errorf("maven publish-time: refusing cross-host redirect from %s to %s", via[0].URL.Host, req.URL.Host)
				}
				return nil
			},
		}
	})
	return a.httpClient
}

func (a *Adapter) publishTimeFromCache(key string) (time.Time, bool) {
	v, ok := a.publishTimeCache.Load(key)
	if !ok {
		return time.Time{}, false
	}
	entry := v.(publishTimeCacheEntry)
	if time.Since(entry.observedAt) > publishTimeCacheTTL {
		a.publishTimeCache.Delete(key)
		return time.Time{}, false
	}
	return entry.t, true
}

func (a *Adapter) cachePublishTime(key string, t time.Time) {
	a.publishTimeCache.Store(key, publishTimeCacheEntry{t: t, observedAt: time.Now()})
}
