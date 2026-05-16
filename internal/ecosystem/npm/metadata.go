package npm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
	"time"
)

type DistInfo struct {
	Integrity string
	Shasum    string
	Tarball   string
}

// VersionEvaluator decides whether a given version of an npm package should be
// hidden from the metadata response. publishedAt is the zero time when the
// upstream packument does not include a publish timestamp for the version.
type VersionEvaluator func(version string, publishedAt time.Time) (deny bool, reason string)

// FilterDeniedVersions removes versions from an npm packument that the
// evaluator marks as denied. It returns the rewritten body, a sorted list of
// removed version strings (for logging), and any parse/serialization error.
//
// dist-tags whose target version is denied are dropped — except `latest`,
// which is REWRITTEN to the surviving version with the most recent publish
// time. Without that rewrite, `npm install <pkg>` (which resolves via
// dist-tags.latest) fails with "no version found" whenever the upstream
// `latest` happens to be inside the cooldown window.
//
// The implementation walks the document twice with encoding/json's streaming
// Decoder so memory usage is bounded by the largest single version manifest
// rather than the size of the whole packument. Large packuments
// (registry.npmjs.org/next is ~24 MB) previously OOM-killed small VMs because
// the unmarshal-into-map[string]any path amplified resident heap roughly
// 10-20x.
func FilterDeniedVersions(body []byte, evaluator VersionEvaluator) ([]byte, []string, error) {
	if evaluator == nil {
		return body, nil, nil
	}

	// Pass one: identify denied versions by walking only the top-level
	// `versions` keys and the `time` map. The bulk of the packument
	// (each per-version manifest) is skipped without allocating.
	denied, versionKeys, times, err := identifyDeniedVersions(body, evaluator)
	if err != nil {
		return nil, nil, err
	}
	if len(denied) == 0 {
		return body, nil, nil
	}

	fallbackLatest := computeFallbackLatest(versionKeys, denied, times)

	// Pass two: stream-rewrite the document, dropping denied entries in
	// `versions` and `time`, and denied targets in `dist-tags` (rewriting
	// `latest` to fallbackLatest when available). Every other top-level
	// key is copied through as a json.RawMessage so we never materialise
	// the full document in memory.
	out, err := rewriteWithoutDenied(body, denied, fallbackLatest)
	if err != nil {
		return nil, nil, err
	}

	removed := make([]string, 0, len(denied))
	for v := range denied {
		removed = append(removed, v)
	}
	sort.Strings(removed)
	return out, removed, nil
}

// computeFallbackLatest picks the dist-tags.latest replacement for a packument
// whose upstream `latest` has been denied. It returns the surviving version
// (versionKeys \ denied) with the most recent publish time in the time map.
// Returns "" when no candidate has a parseable publish time — callers must
// then fall back to dropping the `latest` tag entirely.
func computeFallbackLatest(versionKeys []string, denied map[string]struct{}, times map[string]string) string {
	var best string
	var bestTime time.Time
	for _, v := range versionKeys {
		if _, isDenied := denied[v]; isDenied {
			continue
		}
		t := parsePublishTime(times[v])
		if t.IsZero() {
			continue
		}
		if best == "" || t.After(bestTime) {
			best = v
			bestTime = t
		}
	}
	return best
}

// identifyDeniedVersions performs a streaming first pass over the packument.
// It harvests the publish-time map and the list of version keys, then runs the
// evaluator over each (version, publishedAt) pair. The per-version manifest
// bodies are discarded via json.RawMessage without re-parsing. versionKeys
// and times are returned so a follow-up pass can compute the
// dist-tags.latest replacement when upstream's `latest` is among denied.
func identifyDeniedVersions(body []byte, evaluator VersionEvaluator) (map[string]struct{}, []string, map[string]string, error) {
	dec := json.NewDecoder(bytes.NewReader(body))

	// Read the opening `{`.
	tok, err := dec.Token()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, nil, nil, fmt.Errorf("%w: expected object", ErrMalformedMetadata)
	}

	versionKeys := make([]string, 0)
	times := make(map[string]string)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, nil, nil, fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, nil, nil, fmt.Errorf("%w: non-string object key", ErrMalformedMetadata)
		}

		switch key {
		case "versions":
			keys, err := readVersionKeys(dec)
			if err != nil {
				return nil, nil, nil, err
			}
			versionKeys = append(versionKeys, keys...)
		case "time":
			parsed, err := readTimeMap(dec)
			if err != nil {
				return nil, nil, nil, err
			}
			for k, v := range parsed {
				times[k] = v
			}
		default:
			// Skip the value. json.RawMessage decode consumes one JSON value
			// from the stream without parsing its internal structure.
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return nil, nil, nil, fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
			}
		}
	}

	// Consume the closing `}`. Errors here only matter for malformed input.
	if _, err := dec.Token(); err != nil && err != io.EOF {
		return nil, nil, nil, fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
	}

	if len(versionKeys) == 0 {
		return nil, versionKeys, times, nil
	}

	denied := make(map[string]struct{})
	for _, v := range versionKeys {
		deny, _ := evaluator(v, parsePublishTime(times[v]))
		if deny {
			denied[v] = struct{}{}
		}
	}
	return denied, versionKeys, times, nil
}

// readVersionKeys reads an object value from the decoder and returns its keys
// while discarding the (potentially large) values via json.RawMessage. The
// caller must position the decoder just before the object's opening `{`.
func readVersionKeys(dec *json.Decoder) ([]string, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		// `versions` is not an object — treat as no versions and skip.
		return nil, nil
	}

	keys := make([]string, 0)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, fmt.Errorf("%w: non-string version key", ErrMalformedMetadata)
		}
		keys = append(keys, key)

		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
	}
	return keys, nil
}

// readTimeMap reads the `time` object and returns its string-valued entries.
// Non-string entries (npm sometimes carries an unpublished struct here) are
// skipped silently.
func readTimeMap(dec *json.Decoder) (map[string]string, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, nil
	}
	out := make(map[string]string)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, fmt.Errorf("%w: non-string time key", ErrMalformedMetadata)
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
		}
		var s string
		if json.Unmarshal(raw, &s) == nil {
			out[key] = s
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
	}
	return out, nil
}

// rewriteWithoutDenied performs the second pass: walk the top-level object,
// copying every entry through except for denied versions in `versions`/`time`
// and dist-tags whose target is denied. When fallbackLatest is non-empty and
// upstream's dist-tags.latest is denied, it is rewritten to fallbackLatest
// rather than dropped.
func rewriteWithoutDenied(body []byte, denied map[string]struct{}, fallbackLatest string) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(body))

	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, fmt.Errorf("%w: expected object", ErrMalformedMetadata)
	}

	out := bytes.NewBuffer(make([]byte, 0, len(body)))
	out.WriteByte('{')

	first := true
	writeSep := func() {
		if first {
			first = false
			return
		}
		out.WriteByte(',')
	}

	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, fmt.Errorf("%w: non-string object key", ErrMalformedMetadata)
		}

		switch key {
		case "versions":
			if err := writeFilteredObject(dec, out, key, denied, writeSep, false); err != nil {
				return nil, err
			}
		case "time":
			if err := writeFilteredObject(dec, out, key, denied, writeSep, true); err != nil {
				return nil, err
			}
		case "dist-tags":
			if err := writeFilteredDistTags(dec, out, denied, fallbackLatest, writeSep); err != nil {
				return nil, err
			}
		default:
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return nil, fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
			}
			writeSep()
			if err := writeJSONString(out, key); err != nil {
				return nil, err
			}
			out.WriteByte(':')
			out.Write(raw)
		}
	}

	if _, err := dec.Token(); err != nil && err != io.EOF {
		return nil, fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
	}

	out.WriteByte('}')
	return out.Bytes(), nil
}

// writeFilteredObject emits `"key":{...}` while dropping any entries whose
// keys are present in denied. When allowNonVersionKeys is true (i.e. for the
// `time` object), keys that are not in denied are always preserved — this
// keeps `created`/`modified` and other non-version entries intact even though
// they aren't real versions.
func writeFilteredObject(dec *json.Decoder, out *bytes.Buffer, key string, denied map[string]struct{}, writeSep func(), allowNonVersionKeys bool) error {
	_ = allowNonVersionKeys // documentation; entries not in denied are passed through either way.

	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		// Not an object — preserve whatever value was there by re-reading as RawMessage.
		// To keep behaviour aligned with the previous code we drop on shape mismatch:
		// previous code only filtered when the field was a map. We replicate that by
		// emitting an empty object instead of the original value, mirroring the
		// pre-rewrite legacy fallthrough. In practice npm packuments always shape
		// these fields as objects.
		writeSep()
		if err := writeJSONString(out, key); err != nil {
			return err
		}
		out.WriteByte(':')
		out.WriteByte('{')
		out.WriteByte('}')
		return nil
	}

	writeSep()
	if err := writeJSONString(out, key); err != nil {
		return err
	}
	out.WriteByte(':')
	out.WriteByte('{')

	innerFirst := true
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
		}
		entryKey, ok := keyTok.(string)
		if !ok {
			return fmt.Errorf("%w: non-string key inside %s", ErrMalformedMetadata, key)
		}

		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
		}
		if _, isDenied := denied[entryKey]; isDenied {
			continue
		}
		if !innerFirst {
			out.WriteByte(',')
		}
		innerFirst = false
		if err := writeJSONString(out, entryKey); err != nil {
			return err
		}
		out.WriteByte(':')
		out.Write(raw)
	}
	if _, err := dec.Token(); err != nil {
		return fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
	}
	out.WriteByte('}')
	return nil
}

// writeFilteredDistTags emits the dist-tags object minus any tag whose target
// version is denied. The block is small enough to decode straight into a
// map[string]json.RawMessage. The `latest` tag is special-cased: when its
// upstream target is denied and fallbackLatest is non-empty, the tag is
// rewritten to point at fallbackLatest so `npm install <pkg>` still
// resolves to a cooldown-cleared version.
func writeFilteredDistTags(dec *json.Decoder, out *bytes.Buffer, denied map[string]struct{}, fallbackLatest string, writeSep func()) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		// Preserve weird non-object shapes by skipping the value entirely;
		// callers shouldn't see this in practice.
		return nil
	}

	type tagEntry struct {
		name string
		raw  json.RawMessage
	}
	tags := make([]tagEntry, 0)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
		}
		tagName, ok := keyTok.(string)
		if !ok {
			return fmt.Errorf("%w: non-string dist-tag key", ErrMalformedMetadata)
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
		}
		var target string
		if json.Unmarshal(raw, &target) == nil {
			if _, isDenied := denied[target]; isDenied {
				if tagName == "latest" && fallbackLatest != "" {
					replacement, err := json.Marshal(fallbackLatest)
					if err != nil {
						return fmt.Errorf("%w: encode fallback latest: %v", ErrMalformedMetadata, err)
					}
					tags = append(tags, tagEntry{name: tagName, raw: replacement})
				}
				continue
			}
		}
		tags = append(tags, tagEntry{name: tagName, raw: raw})
	}
	if _, err := dec.Token(); err != nil {
		return fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
	}

	writeSep()
	if err := writeJSONString(out, "dist-tags"); err != nil {
		return err
	}
	out.WriteByte(':')
	out.WriteByte('{')
	for i, t := range tags {
		if i > 0 {
			out.WriteByte(',')
		}
		if err := writeJSONString(out, t.name); err != nil {
			return err
		}
		out.WriteByte(':')
		out.Write(t.raw)
	}
	out.WriteByte('}')
	return nil
}

// writeJSONString writes a JSON-encoded string literal to buf. We delegate to
// json.Marshal so escaping matches what the standard library would emit
// elsewhere in the document.
func writeJSONString(buf *bytes.Buffer, s string) error {
	encoded, err := json.Marshal(s)
	if err != nil {
		return err
	}
	buf.Write(encoded)
	return nil
}

func parsePublishTime(raw string) time.Time {
	if raw == "" {
		return time.Time{}
	}
	parsed, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}
	}
	return parsed
}

func RewriteMetadataTarballURLs(body []byte, publicBaseURL, pathPrefix string) ([]byte, error) {
	var metadata map[string]any
	if err := json.Unmarshal(body, &metadata); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
	}

	versions, ok := metadata["versions"].(map[string]any)
	if !ok {
		return body, nil
	}

	for _, rawVersion := range versions {
		version, ok := rawVersion.(map[string]any)
		if !ok {
			continue
		}
		dist, ok := version["dist"].(map[string]any)
		if !ok {
			continue
		}
		tarball, ok := dist["tarball"].(string)
		if !ok || tarball == "" {
			continue
		}
		rewritten, err := rewriteTarballURL(tarball, publicBaseURL, pathPrefix)
		if err != nil {
			continue
		}
		dist["tarball"] = rewritten
	}

	rewritten, err := json.Marshal(metadata)
	if err != nil {
		return nil, fmt.Errorf("serialize rewritten npm metadata: %w", err)
	}
	return rewritten, nil
}

func PublishTime(body []byte, version string) (*time.Time, error) {
	if version == "" {
		return nil, nil
	}
	var metadata struct {
		Time map[string]string `json:"time"`
	}
	if err := json.Unmarshal(body, &metadata); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
	}
	if metadata.Time == nil {
		return nil, nil
	}
	raw := metadata.Time[version]
	if raw == "" {
		return nil, nil
	}
	publishedAt, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return nil, fmt.Errorf("parse npm publish time for %s: %w", version, err)
	}
	return &publishedAt, nil
}

func DistForVersion(body []byte, version string) (DistInfo, error) {
	if version == "" {
		return DistInfo{}, nil
	}
	var metadata struct {
		Versions map[string]struct {
			Dist DistInfo `json:"dist"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(body, &metadata); err != nil {
		return DistInfo{}, fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
	}
	if metadata.Versions == nil {
		return DistInfo{}, nil
	}
	return metadata.Versions[version].Dist, nil
}

func rewriteTarballURL(tarballURL, publicBaseURL, pathPrefix string) (string, error) {
	parsed, err := url.Parse(tarballURL)
	if err != nil {
		return "", err
	}
	if publicBaseURL == "" {
		return tarballURL, nil
	}
	base, err := url.Parse(publicBaseURL)
	if err != nil {
		return "", err
	}

	prefix := "/" + strings.Trim(pathPrefix, "/")
	if prefix == "/" {
		prefix = ""
	}
	upstreamPath := strings.TrimLeft(parsed.EscapedPath(), "/")
	base.Path = strings.TrimRight(base.Path, "/") + prefix + "/" + upstreamPath
	base.RawQuery = parsed.RawQuery
	return base.String(), nil
}
