package server

import (
	"container/list"
	"context"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/timreynolds/vouch/internal/core"
	"github.com/timreynolds/vouch/internal/ecosystem/npm"
	"github.com/timreynolds/vouch/internal/policy"
)

// npmFilterCacheTTL bounds how long a rewritten packument may be reused
// across concurrent requests. The cooldown gate that drives version
// filtering operates on day-scale boundaries, so a few tens of seconds of
// staleness is acceptable; this window exists primarily to coalesce
// bursts of concurrent callers that would otherwise each allocate a
// fresh ~30 MB rewrite buffer.
const npmFilterCacheTTL = 30 * time.Second

// npmFilterCacheMaxItems caps the number of distinct rewritten
// packuments held in memory. With typical packuments under 1 MB this is
// well-bounded; the cap mainly defends against pathological churn.
const npmFilterCacheMaxItems = 32

// npmFilterFunc matches the underlying rewrite step. It exists as a
// field on npmFilterCache so tests can substitute an instrumented
// implementation and count invocations.
type npmFilterFunc func(body []byte, evaluator npm.VersionEvaluator) ([]byte, []string, error)

// npmFilterCache deduplicates and shares rewritten npm packuments
// across concurrent requests for the same (ecosystem, package) key. The
// rewrite is policy-dependent but the cooldown decision operates on
// day-scale boundaries, so a short TTL is safe. A singleflight.Group
// collapses concurrent misses to a single compute, ensuring callers
// share a single rewritten []byte rather than each allocating one.
type npmFilterCache struct {
	ttl      time.Duration
	maxItems int
	filter   npmFilterFunc
	now      func() time.Time

	sf singleflight.Group

	mu    sync.Mutex
	items map[string]*list.Element
	order *list.List
}

type npmFilterCacheEntry struct {
	key     string
	body    []byte
	removed []string
	expires time.Time
}

func newNPMFilterCache(ttl time.Duration, maxItems int) *npmFilterCache {
	if ttl <= 0 {
		ttl = npmFilterCacheTTL
	}
	if maxItems <= 0 {
		maxItems = npmFilterCacheMaxItems
	}
	return &npmFilterCache{
		ttl:      ttl,
		maxItems: maxItems,
		filter:   npm.FilterDeniedVersions,
		now:      time.Now,
		items:    make(map[string]*list.Element),
		order:    list.New(),
	}
}

// Filter returns the rewritten body and the list of removed versions
// for the given artifact, sharing the result across concurrent callers
// for the same (ecosystem, package) key within the TTL.
func (c *npmFilterCache) Filter(ctx context.Context, artifact *core.Artifact, engine *policy.Engine) ([]byte, []string, error) {
	key := artifact.Request.Ecosystem + "|" + artifact.Request.Name

	if ent, ok := c.lookup(key); ok {
		return ent.body, ent.removed, nil
	}

	v, err, _ := c.sf.Do(key, func() (interface{}, error) {
		// Double-check under the cache lock — a peer may have
		// populated while we were queued behind the singleflight.
		if ent, ok := c.lookup(key); ok {
			return ent, nil
		}

		evaluator := func(version string, publishedAt time.Time) (bool, string) {
			decision := engine.EvaluateVersion(ctx, artifact.Request.Ecosystem, artifact.Request.Name, version, publishedAt)
			return decision.Decision == core.PolicyDeny, decision.Reason
		}
		body, removed, err := c.filter(artifact.Body, evaluator)
		if err != nil {
			return nil, err
		}
		ent := &npmFilterCacheEntry{
			key:     key,
			body:    body,
			removed: removed,
			expires: c.now().Add(c.ttl),
		}
		c.store(ent)
		return ent, nil
	})
	if err != nil {
		return nil, nil, err
	}
	ent := v.(*npmFilterCacheEntry)
	return ent.body, ent.removed, nil
}

func (c *npmFilterCache) lookup(key string) (*npmFilterCacheEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[key]
	if !ok {
		return nil, false
	}
	ent := el.Value.(*npmFilterCacheEntry)
	if !c.now().Before(ent.expires) {
		c.order.Remove(el)
		delete(c.items, key)
		return nil, false
	}
	c.order.MoveToFront(el)
	return ent, true
}

func (c *npmFilterCache) store(ent *npmFilterCacheEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if existing, ok := c.items[ent.key]; ok {
		existing.Value = ent
		c.order.MoveToFront(existing)
		return
	}
	el := c.order.PushFront(ent)
	c.items[ent.key] = el
	for c.order.Len() > c.maxItems {
		oldest := c.order.Back()
		if oldest == nil {
			break
		}
		c.order.Remove(oldest)
		delete(c.items, oldest.Value.(*npmFilterCacheEntry).key)
	}
}

// asMetadataFilter adapts the cache into a MetadataFilter closure for
// wiring through ProxyConfig.
func (c *npmFilterCache) asMetadataFilter(engine *policy.Engine) MetadataFilter {
	return func(ctx context.Context, artifact *core.Artifact) ([]byte, []string, error) {
		return c.Filter(ctx, artifact, engine)
	}
}
