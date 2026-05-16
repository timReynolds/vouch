package pypi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/timreynolds/vouch/internal/core"
	"github.com/timreynolds/vouch/internal/ecosystem"
	"golang.org/x/net/html"
)

type ReleaseFile struct {
	Filename          string      `json:"filename"`
	URL               string      `json:"url"`
	Digests           FileDigests `json:"digests"`
	UploadTime        string      `json:"upload_time"`
	UploadTimeISO8601 string      `json:"upload_time_iso_8601"`
}

type FileDigests struct {
	SHA256 string `json:"sha256"`
}

func RewriteMetadataFileURLs(body []byte, packageName, publicBaseURL, pathPrefix string) ([]byte, error) {
	var metadata map[string]json.RawMessage
	if err := json.Unmarshal(body, &metadata); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
	}

	infoVersion := metadataInfoVersionRaw(metadata["info"])

	if releasesRaw, ok := metadata["releases"]; ok {
		// Decode releases as an ordered map preserving raw file entries so
		// fields we don't touch (digests, requires_python, upload_time, ...)
		// stay byte-equal to the upstream payload.
		var releases map[string][]json.RawMessage
		if err := json.Unmarshal(releasesRaw, &releases); err == nil {
			for version, files := range releases {
				if version == "" {
					continue
				}
				rewriteReleaseFileRawMessages(files, packageName, version, publicBaseURL, pathPrefix)
			}
			marshalled, err := marshalNoEscape(releases)
			if err != nil {
				return nil, fmt.Errorf("serialize rewritten PyPI releases: %w", err)
			}
			metadata["releases"] = marshalled
		}
	}

	if urlsRaw, ok := metadata["urls"]; ok && infoVersion != "" {
		var urls []json.RawMessage
		if err := json.Unmarshal(urlsRaw, &urls); err == nil {
			rewriteReleaseFileRawMessages(urls, packageName, infoVersion, publicBaseURL, pathPrefix)
			marshalled, err := marshalNoEscape(urls)
			if err != nil {
				return nil, fmt.Errorf("serialize rewritten PyPI urls: %w", err)
			}
			metadata["urls"] = marshalled
		}
	}

	rewritten, err := marshalNoEscape(metadata)
	if err != nil {
		return nil, fmt.Errorf("serialize rewritten PyPI metadata: %w", err)
	}
	return rewritten, nil
}

// marshalNoEscape is json.Marshal without the default HTML escaping that
// would replace ">" / "<" / "&" with their \u00xx forms. PyPI's metadata
// frequently includes ">=" / "<" inside requires_python and classifiers,
// and we want those characters to survive the rewrite unchanged.
func marshalNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	// json.Encoder appends a trailing newline; strip it so the result is
	// byte-equivalent to json.Marshal output.
	out := buf.Bytes()
	if n := len(out); n > 0 && out[n-1] == '\n' {
		out = out[:n-1]
	}
	return out, nil
}

// metadataInfoVersionRaw returns the "info.version" field from the raw
// metadata payload without unmarshalling the entire "info" subtree, so
// fields we don't touch (description, classifiers, ...) stay byte-equal
// in the rewritten output.
func metadataInfoVersionRaw(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var info struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		return ""
	}
	return info.Version
}

// RewriteSimpleJSONMetadataFileURLs rewrites file URLs inside a PEP 691
// JSON Simple index body. Each entry in files[] has its url field routed
// through the proxy (using the same _external/ form the HTML rewriter
// produces). All other fields — hashes, yanked, requires-python,
// core-metadata, dist-info-metadata, upload-time, meta.api-version, name,
// etc. — survive byte-equal because we round-trip via json.RawMessage.
func RewriteSimpleJSONMetadataFileURLs(body []byte, packageName, publicBaseURL, pathPrefix string) ([]byte, error) {
	if publicBaseURL == "" {
		return body, nil
	}
	var index map[string]json.RawMessage
	if err := json.Unmarshal(body, &index); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
	}

	filesRaw, ok := index["files"]
	if !ok {
		// Nothing to rewrite; return the original bytes unchanged so a
		// re-run is byte-equal.
		return body, nil
	}

	var files []json.RawMessage
	if err := json.Unmarshal(filesRaw, &files); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
	}

	changed := false
	for i, raw := range files {
		var file map[string]json.RawMessage
		if err := json.Unmarshal(raw, &file); err != nil {
			continue
		}
		urlRaw, ok := file["url"]
		if !ok {
			continue
		}
		var rawURL string
		if err := json.Unmarshal(urlRaw, &rawURL); err != nil || rawURL == "" {
			continue
		}
		// Idempotency guard: if the URL already points at the proxy
		// (under publicBaseURL with the "_external/" marker), running
		// the rewrite again would produce a nested proxy path. Match
		// the same check rewriteJSONDistributionURL uses for the
		// legacy JSON API.
		if parsed, err := url.Parse(rawURL); err == nil && parsed.Scheme != "" && parsed.Host != "" {
			if alreadyProxied(parsed, publicBaseURL, pathPrefix) {
				continue
			}
		}
		rewritten, err := rewriteSimpleDistributionURL(rawURL, packageName, publicBaseURL, pathPrefix)
		if err != nil || rewritten == "" || rewritten == rawURL {
			continue
		}
		encoded, err := marshalNoEscape(rewritten)
		if err != nil {
			continue
		}
		file["url"] = encoded
		// PEP 740: each file MAY carry a `provenance` URL pointing at
		// the Sigstore attestation hosted at pypi.org/integrity/...
		// Rewrite through the same `_external/` scheme so attestation
		// fetches flow through vouch (matters for air-gapped deploys and
		// keeps the audit log complete). Use the version derived from
		// the file's filename — the provenance URL itself ends in
		// "/provenance" so urlFilename can't recover it.
		if provRaw, ok := file["provenance"]; ok && len(provRaw) > 0 {
			version := versionFromDistributionFilename(packageName, urlFilename(rawURL))
			if version != "" {
				var provURL string
				if err := json.Unmarshal(provRaw, &provURL); err == nil && provURL != "" {
					parsed, parseErr := url.Parse(provURL)
					proxied := parseErr == nil && parsed.Scheme != "" && parsed.Host != "" && alreadyProxied(parsed, publicBaseURL, pathPrefix)
					if !proxied {
						if rewrittenProv, err := rewriteDistributionURL(provURL, packageName, version, publicBaseURL, pathPrefix); err == nil && rewrittenProv != "" && rewrittenProv != provURL {
							if encoded, err := marshalNoEscape(rewrittenProv); err == nil {
								file["provenance"] = encoded
							}
						}
					}
				}
			}
		}
		marshalled, err := marshalNoEscape(file)
		if err != nil {
			continue
		}
		files[i] = marshalled
		changed = true
	}

	if !changed {
		return body, nil
	}

	filesMarshalled, err := marshalNoEscape(files)
	if err != nil {
		return nil, fmt.Errorf("serialize rewritten PyPI simple JSON files: %w", err)
	}
	index["files"] = filesMarshalled

	out, err := marshalNoEscape(index)
	if err != nil {
		return nil, fmt.Errorf("serialize rewritten PyPI simple JSON metadata: %w", err)
	}
	return out, nil
}

func RewriteSimpleMetadataFileURLs(body []byte, packageName, publicBaseURL, pathPrefix string) ([]byte, error) {
	if publicBaseURL == "" {
		return body, nil
	}
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
	}

	changed := false
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode && strings.EqualFold(node.Data, "a") {
			// First pass: pull out href so we can derive the version for
			// the PEP 740 data-provenance rewrite below. We do two
			// rewrites in one tag walk so the version-from-filename step
			// runs at most once.
			var hrefIdx = -1
			var provIdx = -1
			for i := range node.Attr {
				switch {
				case strings.EqualFold(node.Attr[i].Key, "href"):
					hrefIdx = i
				case strings.EqualFold(node.Attr[i].Key, "data-provenance"):
					provIdx = i
				}
			}
			if hrefIdx >= 0 {
				originalHref := node.Attr[hrefIdx].Val
				rewritten, err := rewriteSimpleDistributionURL(originalHref, packageName, publicBaseURL, pathPrefix)
				if err == nil && rewritten != "" && rewritten != originalHref {
					node.Attr[hrefIdx].Val = rewritten
					changed = true
				}
				// PEP 740: each anchor MAY carry data-provenance pointing
				// at the Sigstore attestation. Rewrite via the same
				// _external/ scheme so attestation fetches flow through
				// vouch instead of hitting pypi.org directly. The version
				// is derived from the ORIGINAL href filename — the
				// provenance URL ends in /provenance so urlFilename can't
				// recover it, and the rewritten href has _external in
				// place of the filename path component.
				if provIdx >= 0 {
					version := versionFromDistributionFilename(packageName, urlFilename(originalHref))
					if version != "" {
						provURL := node.Attr[provIdx].Val
						rewrittenProv, err := rewriteDistributionURL(provURL, packageName, version, publicBaseURL, pathPrefix)
						if err == nil && rewrittenProv != "" && rewrittenProv != provURL {
							node.Attr[provIdx].Val = rewrittenProv
							changed = true
						}
					}
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(doc)

	if !changed {
		return body, nil
	}
	var rewritten bytes.Buffer
	if err := html.Render(&rewritten, doc); err != nil {
		return nil, fmt.Errorf("serialize rewritten PyPI simple metadata: %w", err)
	}
	return rewritten.Bytes(), nil
}

// coreMetadataDistribution extracts the expected hash and publish time for
// a PEP 658 "*.whl.metadata" sidecar from a PEP 691 JSON simple index.
// The simple index lists each distribution file with its own hashes plus
// an optional "core-metadata" entry carrying the hash of the metadata
// sidecar; we look up the parent wheel by stripping the trailing
// ".metadata" suffix from the requested filename.
func coreMetadataDistribution(body []byte, metadataFilename string, req core.PackageRequest) (ecosystem.DistributionMetadata, error) {
	if req.Kind != core.RequestKindBlob || req.Name == "" || req.Version == "" || metadataFilename == "" {
		return ecosystem.DistributionMetadata{}, nil
	}
	wheelFilename := strings.TrimSuffix(metadataFilename, ".metadata")
	if wheelFilename == "" {
		return ecosystem.DistributionMetadata{}, nil
	}

	var index struct {
		Files []struct {
			Filename     string            `json:"filename"`
			URL          string            `json:"url"`
			Hashes       map[string]string `json:"hashes"`
			CoreMetadata json.RawMessage   `json:"core-metadata"`
			DistInfoMeta json.RawMessage   `json:"dist-info-metadata"`
			UploadTime   string            `json:"upload-time"`
		} `json:"files"`
	}
	if err := json.Unmarshal(body, &index); err != nil {
		return ecosystem.DistributionMetadata{}, fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
	}

	for _, file := range index.Files {
		fname := file.Filename
		if fname == "" {
			fname = urlFilename(file.URL)
		}
		if fname != wheelFilename {
			continue
		}
		hashStr := coreMetadataSHA256(file.CoreMetadata)
		if hashStr == "" {
			hashStr = coreMetadataSHA256(file.DistInfoMeta)
		}
		publishedAt, err := parseSimpleUploadTime(file.UploadTime)
		if err != nil {
			return ecosystem.DistributionMetadata{}, err
		}
		distribution := ecosystem.DistributionMetadata{
			PublishedAt: publishedAt,
			Hash: ecosystem.HashExpectation{
				SHA256: hashStr,
			},
		}
		if hashStr != "" {
			distribution.NativeDigest = "sha256:" + hashStr
		}
		return distribution, nil
	}
	return ecosystem.DistributionMetadata{}, nil
}

// coreMetadataSHA256 decodes the PEP 691 "core-metadata" /
// "dist-info-metadata" field. The field is `false` when no metadata
// sidecar is published and an object like `{"sha256": "..."}` when it
// is. Anything else (a bare `true`, an unknown algorithm) yields the
// empty string.
func coreMetadataSHA256(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("false")) || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	if trimmed[0] != '{' {
		return ""
	}
	var hashes map[string]string
	if err := json.Unmarshal(trimmed, &hashes); err != nil {
		return ""
	}
	return strings.ToLower(hashes["sha256"])
}

func parseSimpleUploadTime(raw string) (*time.Time, error) {
	if raw == "" {
		return nil, nil
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999Z07:00", "2006-01-02T15:04:05Z07:00"} {
		parsed, err := time.Parse(layout, raw)
		if err == nil {
			parsed = parsed.UTC()
			return &parsed, nil
		}
	}
	return nil, fmt.Errorf("parse PyPI simple upload time %q", raw)
}

func distributionMetadata(body []byte, req core.PackageRequest, filename string) (ecosystem.DistributionMetadata, error) {
	if req.Kind != core.RequestKindBlob || req.Name == "" || req.Version == "" {
		return ecosystem.DistributionMetadata{}, nil
	}

	var metadata struct {
		URLs     []ReleaseFile            `json:"urls"`
		Releases map[string][]ReleaseFile `json:"releases"`
	}
	if err := json.Unmarshal(body, &metadata); err != nil {
		return ecosystem.DistributionMetadata{}, fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
	}

	file, ok := releaseFileForVersion(metadata.Releases[req.Version], filename)
	if !ok {
		file, ok = releaseFileForVersion(metadata.URLs, filename)
	}
	if !ok {
		return ecosystem.DistributionMetadata{}, nil
	}

	publishedAt, err := parseUploadTime(file)
	if err != nil {
		return ecosystem.DistributionMetadata{}, err
	}
	sha256Digest := strings.ToLower(file.Digests.SHA256)
	distribution := ecosystem.DistributionMetadata{
		PublishedAt: publishedAt,
		Hash: ecosystem.HashExpectation{
			SHA256: sha256Digest,
		},
	}
	if sha256Digest != "" {
		distribution.NativeDigest = "sha256:" + sha256Digest
	}
	return distribution, nil
}

// rewriteReleaseFileRawMessages rewrites the "url" field in each release
// file entry while preserving the rest of the entry byte-for-byte. This
// keeps fields the proxy doesn't care about (digests, md5_digest,
// requires_python, upload_time, ...) identical to the upstream payload.
func rewriteReleaseFileRawMessages(files []json.RawMessage, packageName, version, publicBaseURL, pathPrefix string) {
	if version == "" {
		return
	}
	for i, raw := range files {
		var file map[string]json.RawMessage
		if err := json.Unmarshal(raw, &file); err != nil {
			continue
		}
		urlRaw, ok := file["url"]
		if !ok {
			continue
		}
		var rawURL string
		if err := json.Unmarshal(urlRaw, &rawURL); err != nil || rawURL == "" {
			continue
		}
		rewritten, ok := rewriteJSONDistributionURL(rawURL, packageName, version, publicBaseURL, pathPrefix)
		if !ok || rewritten == rawURL {
			continue
		}
		encoded, err := marshalNoEscape(rewritten)
		if err != nil {
			continue
		}
		file["url"] = encoded
		marshalled, err := marshalNoEscape(file)
		if err != nil {
			continue
		}
		files[i] = marshalled
	}
}

// rewriteJSONDistributionURL returns the proxied form of a PyPI artifact
// URL or the original URL when it shouldn't be rewritten.
//
// Two guard clauses make the rewrite safe to apply unconditionally:
//
//  1. URLs that already point at the proxy (under publicBaseURL with
//     "/files/_external/" in the path) are returned unchanged so a
//     re-run doesn't produce a nested proxy path.
//
//  2. URLs whose filename doesn't look like a distribution for the
//     current package (different package name, no dist extension) are
//     returned unchanged. PyPI metadata occasionally references vendor
//     download URLs (github.com release tarballs etc.) that we don't
//     want to claim ownership of.
func rewriteJSONDistributionURL(fileURL, packageName, version, publicBaseURL, pathPrefix string) (string, bool) {
	if publicBaseURL == "" {
		return fileURL, false
	}
	parsed, err := url.Parse(fileURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return fileURL, false
	}
	if alreadyProxied(parsed, publicBaseURL, pathPrefix) {
		return fileURL, false
	}
	filename := urlFilename(fileURL)
	if filename == "" {
		return fileURL, false
	}
	if versionFromDistributionFilename(packageName, filename) == "" {
		return fileURL, false
	}
	rewritten, err := rewriteDistributionURL(fileURL, packageName, version, publicBaseURL, pathPrefix)
	if err != nil {
		return fileURL, false
	}
	return rewritten, true
}

// alreadyProxied reports whether the URL already points at our own
// proxied form. Re-running the rewrite on such a URL would produce a
// nested "_external/..." path, so we short-circuit.
func alreadyProxied(parsed *url.URL, publicBaseURL, pathPrefix string) bool {
	base, err := url.Parse(publicBaseURL)
	if err != nil {
		return false
	}
	if !strings.EqualFold(parsed.Host, base.Host) {
		return false
	}
	prefix := "/" + strings.Trim(pathPrefix, "/")
	if prefix == "/" {
		return strings.Contains(parsed.Path, "/files/_external/")
	}
	if !strings.HasPrefix(parsed.Path, prefix+"/") {
		return false
	}
	return strings.Contains(parsed.Path, "/files/_external/")
}

func rewriteDistributionURL(fileURL, packageName, version, publicBaseURL, pathPrefix string) (string, error) {
	if publicBaseURL == "" {
		return fileURL, nil
	}
	parsed, err := url.Parse(fileURL)
	if err != nil {
		return "", err
	}
	base, err := url.Parse(publicBaseURL)
	if err != nil {
		return "", err
	}

	prefix := "/" + strings.Trim(pathPrefix, "/")
	if prefix == "/" {
		prefix = ""
	}
	upstreamPath := distributionProxyUpstreamPath(parsed)
	base.Path = strings.TrimRight(base.Path, "/") + prefix + "/" + url.PathEscape(normalizePackageName(packageName)) + "/" + url.PathEscape(version) + "/files/" + upstreamPath
	base.RawQuery = parsed.RawQuery
	base.Fragment = parsed.Fragment
	return base.String(), nil
}

func rewriteSimpleDistributionURL(fileURL, packageName, publicBaseURL, pathPrefix string) (string, error) {
	filename := urlFilename(fileURL)
	if filename == "" {
		return fileURL, nil
	}
	version := versionFromDistributionFilename(packageName, filename)
	if version == "" {
		return fileURL, nil
	}
	return rewriteDistributionURL(fileURL, packageName, version, publicBaseURL, pathPrefix)
}

func distributionProxyUpstreamPath(parsed *url.URL) string {
	upstreamPath := strings.TrimLeft(parsed.EscapedPath(), "/")
	if parsed.Scheme == "" || parsed.Host == "" {
		return upstreamPath
	}
	return "_external/" + strings.ToLower(parsed.Scheme) + "/" + url.PathEscape(parsed.Host) + "/" + upstreamPath
}

func versionFromDistributionFilename(packageName, filename string) string {
	filename = strings.TrimSpace(filename)
	if filename == "" {
		return ""
	}
	if strings.HasSuffix(strings.ToLower(filename), ".whl") {
		parts := strings.Split(strings.TrimSuffix(filename, ".whl"), "-")
		if len(parts) >= 2 && normalizePackageName(parts[0]) == normalizePackageName(packageName) {
			return parts[1]
		}
	}

	base := stripDistributionExtension(filename)
	pattern := "(?i)^" + normalizedPackagePattern(packageName) + "[-_.]+(.+)$"
	match := regexp.MustCompile(pattern).FindStringSubmatch(base)
	if len(match) != 2 {
		return ""
	}
	return match[1]
}

func stripDistributionExtension(filename string) string {
	lower := strings.ToLower(filename)
	for _, suffix := range []string{
		".tar.gz",
		".tar.bz2",
		".tar.xz",
		".zip",
		".tgz",
		".tar",
		".egg",
		".whl",
	} {
		if strings.HasSuffix(lower, suffix) {
			return filename[:len(filename)-len(suffix)]
		}
	}
	return filename
}

func normalizedPackagePattern(packageName string) string {
	parts := strings.Split(normalizePackageName(packageName), "-")
	for i, part := range parts {
		parts[i] = regexp.QuoteMeta(part)
	}
	return strings.Join(parts, "[-_.]+")
}

func releaseFileForVersion(files []ReleaseFile, filename string) (ReleaseFile, bool) {
	if len(files) == 0 {
		return ReleaseFile{}, false
	}
	for _, file := range files {
		if filename == "" || file.Filename == filename || urlFilename(file.URL) == filename {
			return file, true
		}
	}
	return ReleaseFile{}, false
}

func urlFilename(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	escapedPath := parsed.EscapedPath()
	if escapedPath == "" {
		return ""
	}
	filename := escapedPath[strings.LastIndex(escapedPath, "/")+1:]
	decoded, err := url.PathUnescape(filename)
	if err != nil {
		return filename
	}
	return decoded
}

func parseUploadTime(file ReleaseFile) (*time.Time, error) {
	for _, raw := range []string{file.UploadTimeISO8601, file.UploadTime} {
		if raw == "" {
			continue
		}
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999", "2006-01-02T15:04:05"} {
			parsed, err := time.Parse(layout, raw)
			if err == nil {
				parsed = parsed.UTC()
				return &parsed, nil
			}
		}
		return nil, fmt.Errorf("parse PyPI upload time %q", raw)
	}
	return nil, nil
}
