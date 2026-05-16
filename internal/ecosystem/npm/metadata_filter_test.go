package npm

import (
	"bytes"
	"encoding/json"
	"reflect"
	"sort"
	"testing"
	"time"
)

// samplePackument is a minimal npm packument with three versions spanning
// different publish times and a dist-tags.latest pointing at the newest.
const samplePackument = `{
  "name": "demo",
  "dist-tags": {
    "latest": "3.0.0",
    "beta": "2.0.0",
    "ancient": "1.0.0"
  },
  "versions": {
    "1.0.0": {"name": "demo", "version": "1.0.0", "dist": {"tarball": "https://registry.npmjs.org/demo/-/demo-1.0.0.tgz"}},
    "2.0.0": {"name": "demo", "version": "2.0.0", "dist": {"tarball": "https://registry.npmjs.org/demo/-/demo-2.0.0.tgz"}},
    "3.0.0": {"name": "demo", "version": "3.0.0", "dist": {"tarball": "https://registry.npmjs.org/demo/-/demo-3.0.0.tgz"}}
  },
  "time": {
    "created": "2020-01-01T00:00:00.000Z",
    "modified": "2026-05-01T00:00:00.000Z",
    "1.0.0": "2020-01-01T00:00:00.000Z",
    "2.0.0": "2024-01-01T00:00:00.000Z",
    "3.0.0": "2026-05-01T00:00:00.000Z"
  }
}`

func TestFilterDeniedVersionsRemovesYoungVersions(t *testing.T) {
	cutoff := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	evaluator := func(_ string, publishedAt time.Time) (bool, string) {
		if publishedAt.IsZero() {
			return false, ""
		}
		if publishedAt.After(cutoff) {
			return true, "cooldown"
		}
		return false, ""
	}

	body, removed, err := FilterDeniedVersions([]byte(samplePackument), evaluator)
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	if !reflect.DeepEqual(removed, []string{"3.0.0"}) {
		t.Fatalf("removed = %v, want [3.0.0]", removed)
	}

	var got struct {
		DistTags map[string]string         `json:"dist-tags"`
		Versions map[string]map[string]any `json:"versions"`
		Time     map[string]string         `json:"time"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("unmarshal filtered body: %v", err)
	}
	if _, ok := got.Versions["3.0.0"]; ok {
		t.Fatal("expected version 3.0.0 to be removed from versions map")
	}
	if _, ok := got.Versions["1.0.0"]; !ok {
		t.Fatal("expected version 1.0.0 to remain")
	}
	if _, ok := got.Versions["2.0.0"]; !ok {
		t.Fatal("expected version 2.0.0 to remain")
	}
	if _, ok := got.Time["3.0.0"]; ok {
		t.Fatal("expected time entry for 3.0.0 to be removed")
	}
	if _, ok := got.Time["created"]; !ok {
		t.Fatal("expected non-version time keys to be preserved")
	}
	// dist-tags.latest is REWRITTEN, not dropped — without this, `npm
	// install demo` would fail with "no version found" instead of
	// falling back to the freshest surviving version (2.0.0, published
	// 2024-01-01, the most recent non-denied entry in the time map).
	if got.DistTags["latest"] != "2.0.0" {
		t.Fatalf("expected dist-tags.latest to fall back to 2.0.0, got %q", got.DistTags["latest"])
	}
	if got.DistTags["beta"] != "2.0.0" {
		t.Fatalf("expected dist-tags.beta to remain, got %q", got.DistTags["beta"])
	}
}

// TestFilterDeniedVersionsLatestDroppedWhenNoFallback covers the edge case
// where the denied set covers every version that has a parseable publish
// time — the fallback search yields "" and `latest` is then dropped.
func TestFilterDeniedVersionsLatestDroppedWhenNoFallback(t *testing.T) {
	// Evaluator denies every version, regardless of publish time. The
	// fallback algorithm must return "" because there is no surviving
	// candidate to rewrite `latest` to.
	evaluator := func(string, time.Time) (bool, string) { return true, "deny-all" }

	body, removed, err := FilterDeniedVersions([]byte(samplePackument), evaluator)
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	if len(removed) == 0 {
		t.Fatal("expected at least one removal")
	}
	var got struct {
		DistTags map[string]string `json:"dist-tags"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if _, ok := got.DistTags["latest"]; ok {
		t.Fatalf("expected dist-tags.latest to be absent when every version is denied; got %q", got.DistTags["latest"])
	}
}

func TestFilterDeniedVersionsNoMatchesReturnsInputBytes(t *testing.T) {
	evaluator := func(_ string, _ time.Time) (bool, string) { return false, "" }

	body, removed, err := FilterDeniedVersions([]byte(samplePackument), evaluator)
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	if len(removed) != 0 {
		t.Fatalf("expected no removals, got %v", removed)
	}
	if !bytes.Equal(body, []byte(samplePackument)) {
		t.Fatal("expected body to be returned unchanged when nothing is removed")
	}
}

func TestFilterDeniedVersionsNilEvaluatorIsPassthrough(t *testing.T) {
	body, removed, err := FilterDeniedVersions([]byte(samplePackument), nil)
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	if len(removed) != 0 {
		t.Fatalf("expected no removals, got %v", removed)
	}
	if !bytes.Equal(body, []byte(samplePackument)) {
		t.Fatal("expected nil evaluator to leave body untouched")
	}
}

func TestFilterDeniedVersionsRemovesAllAndAllDistTags(t *testing.T) {
	evaluator := func(_ string, _ time.Time) (bool, string) { return true, "deny-all" }

	body, removed, err := FilterDeniedVersions([]byte(samplePackument), evaluator)
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	sort.Strings(removed)
	if !reflect.DeepEqual(removed, []string{"1.0.0", "2.0.0", "3.0.0"}) {
		t.Fatalf("removed = %v, want [1.0.0 2.0.0 3.0.0]", removed)
	}
	var got struct {
		DistTags map[string]string         `json:"dist-tags"`
		Versions map[string]map[string]any `json:"versions"`
		Time     map[string]string         `json:"time"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(got.Versions) != 0 {
		t.Fatalf("expected versions to be empty, got %v", got.Versions)
	}
	if len(got.DistTags) != 0 {
		t.Fatalf("expected dist-tags to be empty, got %v", got.DistTags)
	}
}

func TestFilterDeniedVersionsMalformedJSON(t *testing.T) {
	_, _, err := FilterDeniedVersions([]byte("{not json"), func(string, time.Time) (bool, string) { return true, "" })
	if err == nil {
		t.Fatal("expected error for malformed json")
	}
}
