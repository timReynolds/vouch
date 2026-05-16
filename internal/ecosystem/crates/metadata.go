package crates

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/timreynolds/vouch/internal/core"
	"github.com/timreynolds/vouch/internal/ecosystem"
)

// IndexEntry is the minimal projection of a sparse-index JSONL record we need
// to satisfy the Adapter contract. The on-disk schema has many more fields
// (deps, features, links, ...) but we deliberately decode only what we use so
// that future cargo-side additions do not break parsing.
type IndexEntry struct {
	Name    string `json:"name"`
	Version string `json:"vers"`
	Cksum   string `json:"cksum"`
	Yanked  bool   `json:"yanked"`
}

// IndexPath returns the sparse-index path component for a crate name, matching
// cargo's routing rules:
//   - 1 char: "1/<name>"
//   - 2 chars: "2/<name>"
//   - 3 chars: "3/<first>/<name>"
//   - 4+ chars: "<first-two>/<next-two>/<name>"
//
// The name is lowercased; `-` and `_` are NOT collapsed (cargo treats them as
// distinct for routing purposes even though it normalises for lookup).
func IndexPath(name string) string {
	name = strings.ToLower(name)
	switch n := len(name); {
	case n == 0:
		return ""
	case n == 1:
		return "1/" + name
	case n == 2:
		return "2/" + name
	case n == 3:
		return "3/" + name[:1] + "/" + name
	default:
		return name[:2] + "/" + name[2:4] + "/" + name
	}
}

// ParseIndex decodes a sparse-index JSONL body into its version entries. An
// empty body or a body whose lines are all blank yields ErrMalformedMetadata.
func ParseIndex(body []byte) ([]IndexEntry, error) {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, fmt.Errorf("%w: empty index body", ErrMalformedMetadata)
	}
	var entries []IndexEntry
	scanner := bufio.NewScanner(bytes.NewReader(body))
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var entry IndexEntry
		if err := json.Unmarshal(line, &entry); err != nil {
			return nil, fmt.Errorf("%w: line %d: %v", ErrMalformedMetadata, lineNum, err)
		}
		if entry.Version == "" {
			return nil, fmt.Errorf("%w: line %d: missing vers", ErrMalformedMetadata, lineNum)
		}
		entries = append(entries, entry)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("%w: no entries", ErrMalformedMetadata)
	}
	return entries, nil
}

// DistributionForVersion finds the index entry matching version and returns
// its DistributionMetadata. Missing cksum or no matching version are reported
// as ErrMalformedMetadata so the proxy treats them as upstream-malformed.
func DistributionForVersion(body []byte, req core.PackageRequest) (ecosystem.DistributionMetadata, error) {
	if req.Kind != core.RequestKindBlob || req.Version == "" {
		return ecosystem.DistributionMetadata{}, nil
	}
	entries, err := ParseIndex(body)
	if err != nil {
		return ecosystem.DistributionMetadata{}, err
	}
	for _, entry := range entries {
		if entry.Version != req.Version {
			continue
		}
		cksum := strings.ToLower(entry.Cksum)
		if cksum == "" {
			return ecosystem.DistributionMetadata{}, fmt.Errorf("%w: missing cksum for %s@%s", ErrMalformedMetadata, req.Name, req.Version)
		}
		return ecosystem.DistributionMetadata{
			NativeDigest: "sha256:" + cksum,
			Hash: ecosystem.HashExpectation{
				SHA256: cksum,
			},
		}, nil
	}
	return ecosystem.DistributionMetadata{}, fmt.Errorf("%w: version %s not found", ErrMalformedMetadata, req.Version)
}
