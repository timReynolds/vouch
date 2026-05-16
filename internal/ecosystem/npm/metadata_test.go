package npm

import (
	"encoding/json"
	"testing"
	"time"
)

func TestRewriteMetadataTarballURLs(t *testing.T) {
	body := []byte(`{"versions":{"1.0.0":{"dist":{"tarball":"https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz","integrity":"sha512-test"}}}}`)

	rewritten, err := RewriteMetadataTarballURLs(body, "http://proxy.local", "/npm/")
	if err != nil {
		t.Fatal(err)
	}

	var got struct {
		Versions map[string]struct {
			Dist DistInfo `json:"dist"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(rewritten, &got); err != nil {
		t.Fatal(err)
	}
	want := "http://proxy.local/npm/left-pad/-/left-pad-1.0.0.tgz"
	if got.Versions["1.0.0"].Dist.Tarball != want {
		t.Fatalf("tarball URL = %q, want %q", got.Versions["1.0.0"].Dist.Tarball, want)
	}
}

func TestPublishTimeAndDistForVersion(t *testing.T) {
	body := []byte(`{"time":{"1.0.0":"2026-05-01T12:00:00.000Z"},"versions":{"1.0.0":{"dist":{"integrity":"sha512-test","shasum":"abc"}}}}`)

	publishedAt, err := PublishTime(body, "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if publishedAt == nil || !publishedAt.Equal(time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)) {
		t.Fatalf("unexpected publish time: %v", publishedAt)
	}
	dist, err := DistForVersion(body, "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if dist.Integrity != "sha512-test" || dist.Shasum != "abc" {
		t.Fatalf("unexpected dist: %+v", dist)
	}
}
