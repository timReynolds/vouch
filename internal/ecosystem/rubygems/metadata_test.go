package rubygems

import (
	"errors"
	"testing"
)

func TestParseInfoVersion(t *testing.T) {
	const sampleBody = `---
1.0.0 |checksum:aaaa1111
1.1.0 bundler:>= 1.0|checksum:BBBB2222,ruby:>= 2.5
2.0.0-x86_64-linux rake:>= 0|checksum:cccc3333,rubygems:>= 0
`

	tests := []struct {
		name         string
		body         string
		version      string
		wantChecksum string
		wantErr      error
	}{
		{
			name:         "first version",
			body:         sampleBody,
			version:      "1.0.0",
			wantChecksum: "aaaa1111",
		},
		{
			name:         "lowercases checksum and ignores other requirements",
			body:         sampleBody,
			version:      "1.1.0",
			wantChecksum: "bbbb2222",
		},
		{
			name:         "platform-suffixed version",
			body:         sampleBody,
			version:      "2.0.0-x86_64-linux",
			wantChecksum: "cccc3333",
		},
		{
			name:    "empty body",
			body:    "",
			version: "1.0.0",
			wantErr: ErrMalformedMetadata,
		},
		{
			name:    "whitespace-only body",
			body:    "   \n\n",
			version: "1.0.0",
			wantErr: ErrMalformedMetadata,
		},
		{
			name:    "missing pipe separator",
			body:    "1.0.0 checksum:aaaa\n",
			version: "1.0.0",
			wantErr: ErrMalformedMetadata,
		},
		{
			name:    "missing checksum field",
			body:    "1.0.0 |ruby:>= 2.5\n",
			version: "1.0.0",
			wantErr: ErrMalformedMetadata,
		},
		{
			name:    "version not present",
			body:    sampleBody,
			version: "9.9.9",
			wantErr: ErrMalformedMetadata,
		},
		{
			name:    "empty version request",
			body:    sampleBody,
			version: "",
			wantErr: ErrMalformedMetadata,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseInfoVersion([]byte(tc.body), tc.version)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("want error %v, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.Version != tc.version {
				t.Errorf("version = %q, want %q", got.Version, tc.version)
			}
			if got.Checksum != tc.wantChecksum {
				t.Errorf("checksum = %q, want %q", got.Checksum, tc.wantChecksum)
			}
		})
	}
}

func TestParseInfoVersionPreservesMismatch(t *testing.T) {
	// The parser does not verify whether the checksum matches the eventual
	// blob — that's the proxy's job. We just want to be sure the value comes
	// through verbatim so the proxy can compare.
	body := []byte("1.2.3 |checksum:DEADBEEF\n")
	got, err := ParseInfoVersion(body, "1.2.3")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Checksum != "deadbeef" {
		t.Fatalf("checksum = %q, want %q", got.Checksum, "deadbeef")
	}
}
