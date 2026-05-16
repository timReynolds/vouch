package maven

import (
	"errors"
	"strings"
	"testing"
)

func TestParsePOM(t *testing.T) {
	tests := []struct {
		name       string
		body       string
		wantErr    bool
		wantGroup  string
		wantArt    string
		wantVer    string
		wantPkging string
	}{
		{
			name: "well-formed",
			body: `<?xml version="1.0"?>
<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>foo</artifactId>
  <version>1.2.3</version>
  <packaging>jar</packaging>
</project>`,
			wantGroup:  "com.example",
			wantArt:    "foo",
			wantVer:    "1.2.3",
			wantPkging: "jar",
		},
		{
			name:      "packaging defaults to empty when absent",
			body:      `<project><groupId>g</groupId><artifactId>a</artifactId><version>1</version></project>`,
			wantGroup: "g", wantArt: "a", wantVer: "1",
		},
		{
			name:    "empty body is malformed",
			body:    "",
			wantErr: true,
		},
		{
			name:    "garbage is malformed",
			body:    "<<<not xml",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pom, err := ParsePOM([]byte(tc.body))
			if tc.wantErr {
				if !errors.Is(err, ErrMalformedMetadata) {
					t.Fatalf("err = %v, want ErrMalformedMetadata", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if pom.GroupID != tc.wantGroup {
				t.Fatalf("GroupID = %q, want %q", pom.GroupID, tc.wantGroup)
			}
			if pom.ArtifactID != tc.wantArt {
				t.Fatalf("ArtifactID = %q, want %q", pom.ArtifactID, tc.wantArt)
			}
			if pom.Version != tc.wantVer {
				t.Fatalf("Version = %q, want %q", pom.Version, tc.wantVer)
			}
			if pom.Packaging != tc.wantPkging {
				t.Fatalf("Packaging = %q, want %q", pom.Packaging, tc.wantPkging)
			}
		})
	}
}

func TestParseChecksumSidecar(t *testing.T) {
	tests := []struct {
		name     string
		body     string
		wantAlgo string
		wantHex  string
		wantErr  bool
	}{
		{
			name:     "sha256 plain",
			body:     strings.Repeat("a", 64),
			wantAlgo: "sha256",
			wantHex:  strings.Repeat("a", 64),
		},
		{
			name:     "sha256 with trailing newline",
			body:     strings.Repeat("0", 64) + "\n",
			wantAlgo: "sha256",
			wantHex:  strings.Repeat("0", 64),
		},
		{
			name:     "sha1 with filename",
			body:     strings.Repeat("9", 40) + "  foo-1.2.3.jar\n",
			wantAlgo: "sha1",
			wantHex:  strings.Repeat("9", 40),
		},
		{
			name:     "md5",
			body:     strings.Repeat("f", 32),
			wantAlgo: "md5",
			wantHex:  strings.Repeat("f", 32),
		},
		{
			name:     "sha512",
			body:     strings.Repeat("1", 128),
			wantAlgo: "sha512",
			wantHex:  strings.Repeat("1", 128),
		},
		{
			name:     "uppercase lowered",
			body:     strings.Repeat("A", 64),
			wantAlgo: "sha256",
			wantHex:  strings.Repeat("a", 64),
		},
		{
			name:    "empty body",
			body:    "",
			wantErr: true,
		},
		{
			name:    "whitespace only",
			body:    "   \n\t",
			wantErr: true,
		},
		{
			name:    "non-hex characters",
			body:    "zzzz" + strings.Repeat("a", 60),
			wantErr: true,
		},
		{
			name:    "unsupported length",
			body:    strings.Repeat("a", 10),
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			algo, hexDigest, err := ParseChecksumSidecar([]byte(tc.body))
			if tc.wantErr {
				if !errors.Is(err, ErrMalformedMetadata) {
					t.Fatalf("err = %v, want ErrMalformedMetadata", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if algo != tc.wantAlgo {
				t.Fatalf("algo = %q, want %q", algo, tc.wantAlgo)
			}
			if hexDigest != tc.wantHex {
				t.Fatalf("hex = %q, want %q", hexDigest, tc.wantHex)
			}
		})
	}
}

func TestParseChecksumSidecarMismatchDetection(t *testing.T) {
	// The adapter itself trusts well-formed bodies; mismatch detection happens
	// in the caller. This test documents that the parser does NOT validate
	// against any reference digest — it just returns what was provided.
	wrongHex := strings.Repeat("b", 64)
	algo, hexDigest, err := ParseChecksumSidecar([]byte(wrongHex))
	if err != nil {
		t.Fatal(err)
	}
	if algo != "sha256" || hexDigest != wrongHex {
		t.Fatalf("parser should pass through caller-provided hex: got algo=%q hex=%q", algo, hexDigest)
	}
}
