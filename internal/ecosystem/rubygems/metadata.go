package rubygems

import (
	"bufio"
	"bytes"
	"fmt"
	"strings"
)

// VersionInfo captures the parsed line for a single version from a compact
// index `/info/<gem>` body.
type VersionInfo struct {
	Version  string
	Checksum string
}

// ParseInfoVersion locates the entry for `version` in a RubyGems compact-index
// `/info/<gem>` body. Returns ErrMalformedMetadata when the body is empty, the
// requested version is absent, or the line is missing the `|` separator or
// `checksum:` field.
//
// Compact-index format (https://guides.rubygems.org/rubygems-org-compact-index-api/):
// each non-header line is `<version>[-<platform>] <deps>|<requirements>`,
// where <requirements> is a comma-separated list of `key:value` pairs
// including `checksum:<hex>`.
func ParseInfoVersion(body []byte, version string) (VersionInfo, error) {
	if version == "" {
		return VersionInfo{}, fmt.Errorf("%w: empty version", ErrMalformedMetadata)
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return VersionInfo{}, fmt.Errorf("%w: empty info body", ErrMalformedMetadata)
	}

	scanner := bufio.NewScanner(bytes.NewReader(body))
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || line == "---" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] != version {
			continue
		}
		pipeIdx := strings.LastIndex(line, "|")
		if pipeIdx < 0 {
			return VersionInfo{}, fmt.Errorf("%w: missing '|' separator for version %q", ErrMalformedMetadata, version)
		}
		requirements := line[pipeIdx+1:]
		checksum := extractChecksum(requirements)
		if checksum == "" {
			return VersionInfo{}, fmt.Errorf("%w: missing checksum for version %q", ErrMalformedMetadata, version)
		}
		return VersionInfo{Version: version, Checksum: strings.ToLower(checksum)}, nil
	}
	if err := scanner.Err(); err != nil {
		return VersionInfo{}, fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
	}
	return VersionInfo{}, fmt.Errorf("%w: version %q not found", ErrMalformedMetadata, version)
}

func extractChecksum(requirements string) string {
	for _, part := range strings.Split(requirements, ",") {
		part = strings.TrimSpace(part)
		if value, ok := strings.CutPrefix(part, "checksum:"); ok {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
