package crates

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

// defaultAPIBase is the crates.io public registry API. We hit it as a side
// channel only when the sparse-index metadata lacks per-version timestamps
// (which it does — `created_at` is exposed solely via the v1 API).
const defaultAPIBase = "https://crates.io/api/v1"

const (
	publishTimeLookupTimeout = 10 * time.Second
	publishTimeMaxRedirects  = 3
	publishTimeCacheTTL      = time.Hour
)

type publishTimeCacheEntry struct {
	t          time.Time
	observedAt time.Time
}

// LookupPublishTime queries https://crates.io/api/v1/crates/{name} and returns
// `versions[].created_at` for the matching version. ok=false is returned for
// every failure mode (network error, 404, parse error, version not found) so
// the caller treats it as "publish time unknown". Errors are surfaced for the
// "malformed body" case so tests can assert on them.
func (a *Adapter) LookupPublishTime(ctx context.Context, name, version string) (time.Time, bool, error) {
	if name == "" || version == "" {
		return time.Time{}, false, nil
	}
	key := name + "@" + version
	if cached, ok := a.publishTimeFromCache(key); ok {
		return cached, true, nil
	}

	// Collapse concurrent identical lookups so a cold cache + N
	// concurrent denials issue at most one call to crates.io.
	v, err, _ := a.publishTimeSF.Do(key, func() (interface{}, error) {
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
	apiBase := a.apiBase
	if apiBase == "" {
		apiBase = defaultAPIBase
	}
	endpoint := apiBase + "/crates/" + url.PathEscape(name)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return time.Time{}, false, nil
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "vouch/publishtime")

	resp, err := a.publishTimeClient().Do(req)
	if err != nil {
		return time.Time{}, false, nil
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return time.Time{}, false, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return time.Time{}, false, nil
	}

	var payload struct {
		Versions []struct {
			Num       string `json:"num"`
			CreatedAt string `json:"created_at"`
		} `json:"versions"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return time.Time{}, false, fmt.Errorf("decode crates.io api response: %w", err)
	}
	for _, v := range payload.Versions {
		if v.Num != version {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, v.CreatedAt)
		if err != nil {
			t, err = time.Parse(time.RFC3339, v.CreatedAt)
			if err != nil {
				return time.Time{}, false, fmt.Errorf("parse crates.io created_at: %w", err)
			}
		}
		a.cachePublishTime(name+"@"+version, t)
		return t, true, nil
	}
	return time.Time{}, false, nil
}

func (a *Adapter) publishTimeClient() *http.Client {
	a.httpOnce.Do(func() {
		a.httpClient = &http.Client{
			Timeout: publishTimeLookupTimeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= publishTimeMaxRedirects {
					return errors.New("crates.io: too many redirects")
				}
				// Pin same-host redirects only — see the matching guard
				// in the maven and rubygems publish-time clients.
				if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
					return fmt.Errorf("crates.io publish-time: refusing cross-host redirect from %s to %s", via[0].URL.Host, req.URL.Host)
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

