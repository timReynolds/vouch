package rubygems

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

// defaultAPIBase is the rubygems.org public API used as a side channel to
// resolve per-version publish times. The compact-index `/info/<name>` body
// served as primary metadata does not include timestamps.
const defaultAPIBase = "https://rubygems.org/api/v1"

const (
	publishTimeLookupTimeout = 10 * time.Second
	publishTimeMaxRedirects  = 3
	publishTimeCacheTTL      = time.Hour
)

type publishTimeCacheEntry struct {
	t          time.Time
	observedAt time.Time
}

// LookupPublishTime queries https://rubygems.org/api/v1/versions/{name}.json
// and finds the entry whose `number` matches `version`, returning its
// `created_at` timestamp. Failure modes (network error, 404, parse error,
// version not found) return ok=false. Parse errors are surfaced so tests can
// distinguish "malformed body" from other failures.
func (a *Adapter) LookupPublishTime(ctx context.Context, name, version string) (time.Time, bool, error) {
	if name == "" || version == "" {
		return time.Time{}, false, nil
	}
	key := name + "@" + version
	if cached, ok := a.publishTimeFromCache(key); ok {
		return cached, true, nil
	}

	// Collapse concurrent identical lookups so a cold cache + N
	// concurrent denials issue at most one call to rubygems.org.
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
	endpoint := apiBase + "/versions/" + url.PathEscape(name) + ".json"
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

	var payload []struct {
		Number    string `json:"number"`
		CreatedAt string `json:"created_at"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return time.Time{}, false, fmt.Errorf("decode rubygems.org api response: %w", err)
	}
	for _, v := range payload {
		if v.Number != version {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, v.CreatedAt)
		if err != nil {
			t, err = time.Parse(time.RFC3339, v.CreatedAt)
			if err != nil {
				return time.Time{}, false, fmt.Errorf("parse rubygems.org created_at: %w", err)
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
					return errors.New("rubygems.org: too many redirects")
				}
				// Pin same-host redirects only — see the matching guard
				// in the maven and crates publish-time clients.
				if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
					return fmt.Errorf("rubygems.org publish-time: refusing cross-host redirect from %s to %s", via[0].URL.Host, req.URL.Host)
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
