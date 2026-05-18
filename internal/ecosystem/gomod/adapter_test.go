package gomod

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/timreynolds/vouch/internal/core"
)

func TestParseRequestGOPROXYEndpoints(t *testing.T) {
	adapter := NewAdapter("/go/")
	tests := []struct {
		path        string
		wantName    string
		wantVersion string
		wantKind    core.RequestKind
	}{
		{
			path:     "/go/golang.org/x/mod/@v/list",
			wantName: "golang.org/x/mod",
			wantKind: core.RequestKindMetadata,
		},
		{
			path:        "/go/golang.org/x/mod/@v/v0.35.0.info",
			wantName:    "golang.org/x/mod",
			wantVersion: "v0.35.0",
			wantKind:    core.RequestKindMetadata,
		},
		{
			path:        "/go/golang.org/x/mod/@v/v0.35.0.mod",
			wantName:    "golang.org/x/mod",
			wantVersion: "v0.35.0",
			wantKind:    core.RequestKindMetadata,
		},
		{
			path:        "/go/golang.org/x/mod/@v/v0.35.0.zip",
			wantName:    "golang.org/x/mod",
			wantVersion: "v0.35.0",
			wantKind:    core.RequestKindBlob,
		},
		{
			path:     "/go/golang.org/x/mod/@latest",
			wantName: "golang.org/x/mod",
			wantKind: core.RequestKindMetadata,
		},
		{
			path:        "/go/example.com/!m/@v/v1.2.3.zip",
			wantName:    "example.com/M",
			wantVersion: "v1.2.3",
			wantKind:    core.RequestKindBlob,
		},
		{
			path:        "/go/example.com/mod/@v/v1.2.3-!r!c1.info",
			wantName:    "example.com/mod",
			wantVersion: "v1.2.3-RC1",
			wantKind:    core.RequestKindMetadata,
		},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tt.path, nil)
			got, err := adapter.ParseRequest(req)
			if err != nil {
				t.Fatal(err)
			}
			if got == nil {
				t.Fatal("ParseRequest returned nil")
			}
			if got.Name != tt.wantName || got.Version != tt.wantVersion || got.Kind != tt.wantKind {
				t.Fatalf("ParseRequest = name %q version %q kind %q, want name %q version %q kind %q",
					got.Name, got.Version, got.Kind, tt.wantName, tt.wantVersion, tt.wantKind)
			}
			upstreamPath, err := adapter.UpstreamPath(*got)
			if err != nil {
				t.Fatal(err)
			}
			if upstreamPath != tt.path[len("/go/"):] {
				t.Fatalf("UpstreamPath = %q, want %q", upstreamPath, tt.path[len("/go/"):])
			}
		})
	}
}

func TestParseRequestRejectsNonProxyShapes(t *testing.T) {
	adapter := NewAdapter("/go/")
	for _, path := range []string{
		"/go/",
		"/go/golang.org/x/mod",
		"/go/golang.org/x/mod/@v/",
		"/go/golang.org/x/mod/@v/v0.35.0.txt",
		"/go/golang.org/x/mod/@latest/extra",
	} {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			got, err := adapter.ParseRequest(req)
			if err != nil {
				t.Fatal(err)
			}
			if got != nil {
				t.Fatalf("ParseRequest returned %#v, want nil", got)
			}
		})
	}
}

func TestMetadataRequestForZipUsesInfoEndpoint(t *testing.T) {
	adapter := NewAdapter("/go/")
	req := core.PackageRequest{
		Ecosystem: "go",
		Name:      "example.com/M",
		Version:   "v1.2.3-RC1",
		Kind:      core.RequestKindBlob,
		Path:      "/go/example.com/!m/@v/v1.2.3-!r!c1.zip",
	}
	got, err := adapter.MetadataRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("MetadataRequest returned nil")
	}
	want := "/go/example.com/!m/@v/v1.2.3-!r!c1.info"
	if got.Path != want {
		t.Fatalf("metadata path = %q, want %q", got.Path, want)
	}
}

func TestDistributionMetadataUsesInfoTime(t *testing.T) {
	adapter := NewAdapter("/go/")
	body := []byte(`{"Version":"v0.35.0","Time":"2026-05-01T12:34:56Z"}`)
	got, err := adapter.DistributionMetadata(body, core.PackageRequest{Kind: core.RequestKindBlob})
	if err != nil {
		t.Fatal(err)
	}
	if got.PublishedAt == nil {
		t.Fatal("PublishedAt is nil")
	}
	want := time.Date(2026, 5, 1, 12, 34, 56, 0, time.UTC)
	if !got.PublishedAt.Equal(want) {
		t.Fatalf("PublishedAt = %s, want %s", got.PublishedAt, want)
	}
}

func TestSerializeErrorMatchesGOPROXYPlainText(t *testing.T) {
	adapter := NewAdapter("/go/")
	resp := httptest.NewRecorder()
	if err := adapter.SerializeError(resp, nil, http.StatusNotFound, "upstream not found"); err != nil {
		t.Fatal(err)
	}
	if got := resp.Header().Get("Content-Type"); got != "text/plain; charset=utf-8" {
		t.Fatalf("Content-Type = %q, want text/plain; charset=utf-8", got)
	}
	if resp.Body.String() != "upstream not found\n" {
		t.Fatalf("body = %q", resp.Body.String())
	}
}
