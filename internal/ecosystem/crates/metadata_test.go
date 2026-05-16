package crates

import (
	"errors"
	"net/http"
	"testing"

	"github.com/timreynolds/vouch/internal/core"
)

func TestIndexPath(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		want string
	}{
		{name: "a", want: "1/a"},
		{name: "ab", want: "2/ab"},
		{name: "abc", want: "3/a/abc"},
		{name: "serde", want: "se/rd/serde"},
		{name: "tokio", want: "to/ki/tokio"},
		{name: "rand_core", want: "ra/nd/rand_core"},
		// Lowercasing — cargo lowercases for routing.
		{name: "Serde", want: "se/rd/serde"},
		// `_`/`-` are NOT collapsed for routing.
		{name: "my-crate", want: "my/-c/my-crate"},
		{name: "my_crate", want: "my/_c/my_crate"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := IndexPath(tc.name)
			if got != tc.want {
				t.Fatalf("IndexPath(%q) = %q, want %q", tc.name, got, tc.want)
			}
		})
	}
}

func TestParseIndexHappyPath(t *testing.T) {
	t.Parallel()
	body := []byte(`{"name":"serde","vers":"1.0.0","cksum":"aaaa","yanked":false}
{"name":"serde","vers":"1.0.1","cksum":"bbbb","yanked":false}
{"name":"serde","vers":"1.0.2","cksum":"cccc","yanked":true}
`)
	got, err := ParseIndex(body)
	if err != nil {
		t.Fatalf("ParseIndex: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d entries, want 3", len(got))
	}
	if got[1].Version != "1.0.1" || got[1].Cksum != "bbbb" {
		t.Fatalf("entry[1] = %+v", got[1])
	}
	if !got[2].Yanked {
		t.Fatalf("entry[2] should be yanked")
	}
}

func TestParseIndexSkipsBlankLines(t *testing.T) {
	t.Parallel()
	body := []byte("\n\n{\"name\":\"a\",\"vers\":\"1\",\"cksum\":\"deadbeef\"}\n\n")
	got, err := ParseIndex(body)
	if err != nil {
		t.Fatalf("ParseIndex: %v", err)
	}
	if len(got) != 1 || got[0].Version != "1" {
		t.Fatalf("got %+v", got)
	}
}

func TestParseIndexMalformed(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		body string
	}{
		{name: "empty", body: ""},
		{name: "whitespace only", body: "\n\n   \n"},
		{name: "invalid JSON", body: "{not json\n"},
		{name: "missing vers", body: `{"name":"serde","cksum":"abc"}` + "\n"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := ParseIndex([]byte(tc.body))
			if err == nil {
				t.Fatalf("ParseIndex(%q) = nil, want error", tc.body)
			}
			if !errors.Is(err, ErrMalformedMetadata) {
				t.Fatalf("error %v should wrap ErrMalformedMetadata", err)
			}
		})
	}
}

func TestDistributionForVersionHappyPath(t *testing.T) {
	t.Parallel()
	body := []byte(`{"name":"serde","vers":"1.0.0","cksum":"AAAA","yanked":false}
{"name":"serde","vers":"1.0.1","cksum":"BBBB","yanked":false}
`)
	req := core.PackageRequest{
		Ecosystem: "crates",
		Name:      "serde",
		Version:   "1.0.1",
		Kind:      core.RequestKindBlob,
		Method:    http.MethodGet,
		Path:      "/crates/blobs/serde/serde-1.0.1.crate",
	}
	got, err := DistributionForVersion(body, req)
	if err != nil {
		t.Fatalf("DistributionForVersion: %v", err)
	}
	if got.Hash.SHA256 != "bbbb" {
		t.Fatalf("SHA256 = %q, want %q", got.Hash.SHA256, "bbbb")
	}
	if got.NativeDigest != "sha256:bbbb" {
		t.Fatalf("NativeDigest = %q, want sha256:bbbb", got.NativeDigest)
	}
	if got.PublishedAt != nil {
		t.Fatalf("PublishedAt should be nil, got %v", got.PublishedAt)
	}
}

func TestDistributionForVersionChecksumPassthrough(t *testing.T) {
	t.Parallel()
	// The adapter must not validate the cksum — it surfaces whatever the
	// upstream body contains, so the proxy layer is the one source of truth
	// for hash enforcement.
	body := []byte(`{"name":"x","vers":"1.0","cksum":"feedface"}` + "\n")
	req := core.PackageRequest{
		Ecosystem: "crates",
		Name:      "x",
		Version:   "1.0",
		Kind:      core.RequestKindBlob,
	}
	got, err := DistributionForVersion(body, req)
	if err != nil {
		t.Fatalf("DistributionForVersion: %v", err)
	}
	if got.Hash.SHA256 != "feedface" {
		t.Fatalf("checksum not passed through: %q", got.Hash.SHA256)
	}
}

func TestDistributionForVersionErrors(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		body string
		req  core.PackageRequest
	}{
		{
			name: "empty body",
			body: "",
			req: core.PackageRequest{
				Name: "x", Version: "1.0", Kind: core.RequestKindBlob,
			},
		},
		{
			name: "missing cksum",
			body: `{"name":"x","vers":"1.0"}` + "\n",
			req: core.PackageRequest{
				Name: "x", Version: "1.0", Kind: core.RequestKindBlob,
			},
		},
		{
			name: "no matching version",
			body: `{"name":"x","vers":"1.0","cksum":"ab"}` + "\n",
			req: core.PackageRequest{
				Name: "x", Version: "9.9", Kind: core.RequestKindBlob,
			},
		},
		{
			name: "invalid JSON",
			body: "{bad\n",
			req: core.PackageRequest{
				Name: "x", Version: "1.0", Kind: core.RequestKindBlob,
			},
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := DistributionForVersion([]byte(tc.body), tc.req)
			if err == nil {
				t.Fatalf("expected error")
			}
			if !errors.Is(err, ErrMalformedMetadata) {
				t.Fatalf("error %v should wrap ErrMalformedMetadata", err)
			}
		})
	}
}

func TestDistributionForVersionSkipsNonBlobRequest(t *testing.T) {
	t.Parallel()
	got, err := DistributionForVersion([]byte("garbage"), core.PackageRequest{Kind: core.RequestKindMetadata})
	if err != nil {
		t.Fatalf("metadata kind should be a no-op, got %v", err)
	}
	if got.NativeDigest != "" || got.Hash.SHA256 != "" {
		t.Fatalf("metadata kind should yield zero value, got %+v", got)
	}
}
