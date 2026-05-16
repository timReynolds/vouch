package npm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

// buildLargePackument constructs a synthetic packument with numVersions
// versions. Each version manifest carries a fake `dependencies` map sized to
// roughly depBytes characters so the overall body comfortably exceeds 1 MB.
// Version strings are "0.0.<i>".
func buildLargePackument(t testing.TB, numVersions, depBytes int) (body []byte, allVersions []string) {
	t.Helper()

	deps := make(map[string]string, depBytes/40)
	// each entry ~ 40 chars in the marshalled form
	for i := 0; len(deps)*40 < depBytes; i++ {
		deps[fmt.Sprintf("dep-package-%04d", i)] = "^1.2.3"
	}

	versions := make(map[string]any, numVersions)
	times := make(map[string]string, numVersions+2)
	times["created"] = "2020-01-01T00:00:00.000Z"
	times["modified"] = "2026-05-01T00:00:00.000Z"
	allVersions = make([]string, 0, numVersions)
	base := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < numVersions; i++ {
		v := fmt.Sprintf("0.0.%d", i)
		allVersions = append(allVersions, v)
		versions[v] = map[string]any{
			"name":         "demo",
			"version":      v,
			"dependencies": deps,
			"dist": map[string]any{
				"tarball": fmt.Sprintf("https://registry.npmjs.org/demo/-/demo-%s.tgz", v),
			},
		}
		times[v] = base.AddDate(0, 0, i).Format(time.RFC3339)
	}

	packument := map[string]any{
		"name": "demo",
		"dist-tags": map[string]string{
			"latest": fmt.Sprintf("0.0.%d", numVersions-1),
			"old":    "0.0.0",
		},
		"versions": versions,
		"time":     times,
	}
	b, err := json.Marshal(packument)
	if err != nil {
		t.Fatalf("marshal large packument: %v", err)
	}
	return b, allVersions
}

func TestFilterDeniedVersionsStreamingLargePackument(t *testing.T) {
	const numVersions = 200
	const depBytes = 8 * 1024 // 8 KB per version → > 1 MB total

	body, allVersions := buildLargePackument(t, numVersions, depBytes)
	if len(body) < 1<<20 {
		t.Fatalf("expected synthetic packument > 1 MB, got %d bytes", len(body))
	}

	// Deny every second version. The newest version (used by dist-tags.latest)
	// is deliberately included so we verify dist-tags pruning.
	deniedSet := make(map[string]struct{})
	for i, v := range allVersions {
		if i%2 == 1 || v == allVersions[numVersions-1] {
			deniedSet[v] = struct{}{}
		}
	}
	evaluator := func(version string, _ time.Time) (bool, string) {
		_, denied := deniedSet[version]
		return denied, ""
	}

	out, removed, err := FilterDeniedVersions(body, evaluator)
	if err != nil {
		t.Fatalf("filter: %v", err)
	}

	// Output must be valid JSON.
	var parsed struct {
		Name     string                     `json:"name"`
		DistTags map[string]string          `json:"dist-tags"`
		Versions map[string]json.RawMessage `json:"versions"`
		Time     map[string]string          `json:"time"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}

	// Versions: exactly the allowed ones must be present.
	wantAllowed := make(map[string]struct{})
	for _, v := range allVersions {
		if _, denied := deniedSet[v]; !denied {
			wantAllowed[v] = struct{}{}
		}
	}
	if len(parsed.Versions) != len(wantAllowed) {
		t.Fatalf("versions count = %d, want %d", len(parsed.Versions), len(wantAllowed))
	}
	for v := range wantAllowed {
		if _, ok := parsed.Versions[v]; !ok {
			t.Fatalf("expected version %s in output", v)
		}
	}
	for v := range deniedSet {
		if _, ok := parsed.Versions[v]; ok {
			t.Fatalf("denied version %s should not be in output", v)
		}
	}

	// Time: denied versions removed, but non-version sentinels preserved.
	if _, ok := parsed.Time["created"]; !ok {
		t.Fatal("expected time.created to be preserved")
	}
	if _, ok := parsed.Time["modified"]; !ok {
		t.Fatal("expected time.modified to be preserved")
	}
	for v := range deniedSet {
		if _, ok := parsed.Time[v]; ok {
			t.Fatalf("denied time entry %s should be removed", v)
		}
	}
	for v := range wantAllowed {
		if _, ok := parsed.Time[v]; !ok {
			t.Fatalf("expected time entry %s to remain", v)
		}
	}

	// dist-tags: `latest` pointed at 0.0.<numVersions-1> (denied) so it
	// must be REWRITTEN to the surviving version with the most recent
	// publish time. Times are AddDate(0, 0, i)-spaced; with odd indices
	// denied, the freshest survivor is 0.0.<numVersions-2>.
	wantLatest := fmt.Sprintf("0.0.%d", numVersions-2)
	if parsed.DistTags["latest"] != wantLatest {
		t.Fatalf("dist-tags.latest = %q, want %q (freshest surviving)", parsed.DistTags["latest"], wantLatest)
	}
	if parsed.DistTags["old"] != "0.0.0" {
		t.Fatalf("dist-tags.old = %q, want 0.0.0", parsed.DistTags["old"])
	}

	// removed slice must exactly match denied set, sorted.
	wantRemoved := make([]string, 0, len(deniedSet))
	for v := range deniedSet {
		wantRemoved = append(wantRemoved, v)
	}
	sort.Strings(wantRemoved)
	if !reflect.DeepEqual(removed, wantRemoved) {
		t.Fatalf("removed mismatch:\n got %v\nwant %v", removed, wantRemoved)
	}
}

func TestFilterDeniedVersionsEquivalentToLegacy(t *testing.T) {
	// Equivalence: filtering the sample fixture through the streaming filter
	// must yield the same logical document as filtering it via the old
	// map[string]any approach. Compare via parsed-map equality so key order
	// differences are tolerated.
	evaluator := func(version string, _ time.Time) (bool, string) {
		return version == "2.0.0", "test"
	}
	out, _, err := FilterDeniedVersions([]byte(samplePackument), evaluator)
	if err != nil {
		t.Fatalf("filter: %v", err)
	}

	want := legacyFilter([]byte(samplePackument), evaluator, t)
	var gotMap, wantMap map[string]any
	if err := json.Unmarshal(out, &gotMap); err != nil {
		t.Fatalf("unmarshal got: %v", err)
	}
	if err := json.Unmarshal(want, &wantMap); err != nil {
		t.Fatalf("unmarshal want: %v", err)
	}
	if !reflect.DeepEqual(gotMap, wantMap) {
		t.Fatalf("streaming output not equivalent to legacy output:\n got = %v\nwant = %v", gotMap, wantMap)
	}
}

// legacyFilter is the previous map[string]any-based implementation, kept here
// purely so the equivalence test pins behaviour.
func legacyFilter(body []byte, evaluator VersionEvaluator, t *testing.T) []byte {
	t.Helper()
	var packument map[string]any
	if err := json.Unmarshal(body, &packument); err != nil {
		t.Fatalf("legacy unmarshal: %v", err)
	}
	versions, _ := packument["versions"].(map[string]any)
	times, _ := packument["time"].(map[string]any)
	denied := make(map[string]struct{})
	for v := range versions {
		pt := time.Time{}
		if raw, ok := times[v].(string); ok {
			if parsed, err := time.Parse(time.RFC3339, raw); err == nil {
				pt = parsed
			}
		}
		deny, _ := evaluator(v, pt)
		if deny {
			denied[v] = struct{}{}
			delete(versions, v)
			delete(times, v)
		}
	}
	if distTags, ok := packument["dist-tags"].(map[string]any); ok {
		for tag, target := range distTags {
			if s, ok := target.(string); ok {
				if _, isDenied := denied[s]; isDenied {
					delete(distTags, tag)
				}
			}
		}
	}
	out, err := json.Marshal(packument)
	if err != nil {
		t.Fatalf("legacy marshal: %v", err)
	}
	return out
}

func TestFilterDeniedVersionsPreservesUnknownTopLevelKeys(t *testing.T) {
	// Make sure arbitrary top-level keys (npm packuments include things like
	// `_id`, `_rev`, `readme`, `maintainers`, `repository`) round-trip
	// untouched through the streaming filter.
	body := []byte(`{
        "_id": "demo",
        "_rev": "1-abc",
        "name": "demo",
        "readme": "hello",
        "maintainers": [{"name":"alice"}],
        "dist-tags": {"latest":"1.0.0"},
        "versions": {
            "1.0.0": {"name":"demo","version":"1.0.0"},
            "2.0.0": {"name":"demo","version":"2.0.0"}
        },
        "time": {
            "created":"2020-01-01T00:00:00.000Z",
            "1.0.0":"2020-01-01T00:00:00.000Z",
            "2.0.0":"2024-01-01T00:00:00.000Z"
        }
    }`)
	evaluator := func(version string, _ time.Time) (bool, string) {
		return version == "2.0.0", ""
	}
	out, _, err := FilterDeniedVersions(body, evaluator)
	if err != nil {
		t.Fatalf("filter: %v", err)
	}

	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if parsed["_id"] != "demo" || parsed["_rev"] != "1-abc" || parsed["readme"] != "hello" {
		t.Fatalf("unexpected top-level fields: %v", parsed)
	}
	maintainers, ok := parsed["maintainers"].([]any)
	if !ok || len(maintainers) != 1 {
		t.Fatalf("maintainers not preserved: %v", parsed["maintainers"])
	}
}

func TestFilterDeniedVersionsNoTimeMap(t *testing.T) {
	// Packument with no `time` map: evaluator should still see versions
	// (with zero publish time) and the filter should still apply.
	body := []byte(`{"versions":{"1.0.0":{"name":"x"},"2.0.0":{"name":"x"}}}`)
	evaluator := func(version string, _ time.Time) (bool, string) {
		return version == "2.0.0", ""
	}
	out, removed, err := FilterDeniedVersions(body, evaluator)
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	if !reflect.DeepEqual(removed, []string{"2.0.0"}) {
		t.Fatalf("removed = %v, want [2.0.0]", removed)
	}
	if !bytes.Contains(out, []byte(`"1.0.0"`)) {
		t.Fatalf("expected 1.0.0 in output, got %s", string(out))
	}
	if bytes.Contains(out, []byte(`"2.0.0"`)) {
		t.Fatalf("did not expect 2.0.0 in output, got %s", string(out))
	}
}

func TestFilterDeniedVersionsTimeBeforeVersions(t *testing.T) {
	// Confirm the first-pass scanner handles either key order.
	bodyA := []byte(`{"time":{"1.0.0":"2020-01-01T00:00:00.000Z","2.0.0":"2024-01-01T00:00:00.000Z"},"versions":{"1.0.0":{},"2.0.0":{}}}`)
	bodyB := []byte(`{"versions":{"1.0.0":{},"2.0.0":{}},"time":{"1.0.0":"2020-01-01T00:00:00.000Z","2.0.0":"2024-01-01T00:00:00.000Z"}}`)

	cutoff := time.Date(2023, 1, 1, 0, 0, 0, 0, time.UTC)
	evaluator := func(_ string, publishedAt time.Time) (bool, string) {
		return publishedAt.After(cutoff), ""
	}

	for _, body := range [][]byte{bodyA, bodyB} {
		_, removed, err := FilterDeniedVersions(body, evaluator)
		if err != nil {
			t.Fatalf("filter: %v", err)
		}
		if !reflect.DeepEqual(removed, []string{"2.0.0"}) {
			t.Fatalf("removed = %v, want [2.0.0] for %s", removed, string(body))
		}
	}
}

// BenchmarkFilterLargePackument reports allocs for a multi-megabyte packument.
// Informational only — the assertion is just that it completes.
func BenchmarkFilterLargePackument(b *testing.B) {
	body, allVersions := buildLargePackument(b, 500, 8*1024)
	b.Logf("packument size: %d bytes (%.2f MB)", len(body), float64(len(body))/(1<<20))

	deniedSet := make(map[string]struct{})
	for i, v := range allVersions {
		if i%2 == 0 {
			deniedSet[v] = struct{}{}
		}
	}
	evaluator := func(version string, _ time.Time) (bool, string) {
		_, denied := deniedSet[version]
		return denied, ""
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, _, err := FilterDeniedVersions(body, evaluator)
		if err != nil {
			b.Fatalf("filter: %v", err)
		}
		if len(out) == 0 {
			b.Fatal("empty output")
		}
	}
}

// BenchmarkFilterLargePackumentLegacy filters the same input through the
// previous map[string]any-based approach so the streaming win is visible
// when running both benchmarks side by side. Informational only.
func BenchmarkFilterLargePackumentLegacy(b *testing.B) {
	body, allVersions := buildLargePackument(b, 500, 8*1024)
	b.Logf("packument size: %d bytes (%.2f MB)", len(body), float64(len(body))/(1<<20))

	deniedSet := make(map[string]struct{})
	for i, v := range allVersions {
		if i%2 == 0 {
			deniedSet[v] = struct{}{}
		}
	}
	evaluator := func(version string, _ time.Time) (bool, string) {
		_, denied := deniedSet[version]
		return denied, ""
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var packument map[string]any
		if err := json.Unmarshal(body, &packument); err != nil {
			b.Fatal(err)
		}
		versions, _ := packument["versions"].(map[string]any)
		times, _ := packument["time"].(map[string]any)
		for v := range versions {
			pt := time.Time{}
			if raw, ok := times[v].(string); ok {
				if parsed, err := time.Parse(time.RFC3339, raw); err == nil {
					pt = parsed
				}
			}
			if deny, _ := evaluator(v, pt); deny {
				delete(versions, v)
				delete(times, v)
			}
		}
		out, err := json.Marshal(packument)
		if err != nil {
			b.Fatal(err)
		}
		if len(out) == 0 {
			b.Fatal("empty output")
		}
	}
}

// Make sure samplePackument's tag remains a known shape — guards against
// drift in the shared fixture. Uses strings.Contains as a cheap sanity check.
func TestSamplePackumentShape(t *testing.T) {
	if !strings.Contains(samplePackument, `"versions"`) {
		t.Fatal("sample fixture missing versions key")
	}
}
