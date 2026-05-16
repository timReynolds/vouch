package maven

import (
	"encoding/xml"
	"fmt"
	"strings"
)

// POM captures the minimal set of fields vouch parses from a Maven POM.
// Additional fields are tolerated and ignored by encoding/xml.
type POM struct {
	XMLName    xml.Name `xml:"project"`
	GroupID    string   `xml:"groupId"`
	ArtifactID string   `xml:"artifactId"`
	Version    string   `xml:"version"`
	Packaging  string   `xml:"packaging"`
}

// ParsePOM decodes a Maven POM XML body, wrapping any XML errors as
// ErrMalformedMetadata.
func ParsePOM(body []byte) (*POM, error) {
	if len(body) == 0 {
		return nil, fmt.Errorf("%w: empty POM", ErrMalformedMetadata)
	}
	var pom POM
	if err := xml.Unmarshal(body, &pom); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedMetadata, err)
	}
	return &pom, nil
}

// ParseChecksumSidecar parses a Maven checksum sidecar body and returns the
// algorithm name (e.g. "sha1", "sha256", "sha512", "md5") and the lower-case
// hex digest.
//
// Sidecars are typically the raw hex digest, optionally followed by whitespace
// and a filename (BSD / coreutils style). Empty bodies and bodies that don't
// contain a recognised hex digest are rejected as ErrMalformedMetadata.
func ParseChecksumSidecar(body []byte) (algo string, hexDigest string, err error) {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return "", "", fmt.Errorf("%w: empty checksum sidecar", ErrMalformedMetadata)
	}
	// First whitespace-separated token only.
	if idx := strings.IndexAny(trimmed, " \t\r\n"); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	trimmed = strings.ToLower(trimmed)
	if !isHex(trimmed) {
		return "", "", fmt.Errorf("%w: non-hex checksum body", ErrMalformedMetadata)
	}
	switch len(trimmed) {
	case 32:
		return "md5", trimmed, nil
	case 40:
		return "sha1", trimmed, nil
	case 64:
		return "sha256", trimmed, nil
	case 128:
		return "sha512", trimmed, nil
	default:
		return "", "", fmt.Errorf("%w: unsupported checksum length %d", ErrMalformedMetadata, len(trimmed))
	}
}

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
		case r >= 'a' && r <= 'f':
		case r >= 'A' && r <= 'F':
		default:
			return false
		}
	}
	return true
}
