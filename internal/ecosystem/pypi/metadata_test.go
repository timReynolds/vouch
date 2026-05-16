package pypi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/timreynolds/vouch/internal/core"
)

func TestRewriteMetadataFileURLs(t *testing.T) {
	body := []byte(`{
		"info": {"version": "1.0.0"},
		"releases": {
			"1.0.0": [{
				"filename": "sample_project-1.0.0-py3-none-any.whl",
				"url": "https://files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl",
				"digests": {"sha256": "abc"}
			}]
		},
		"urls": [{
			"filename": "sample_project-1.0.0-py3-none-any.whl",
			"url": "https://files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl",
			"digests": {"sha256": "abc"}
		}]
	}`)

	rewritten, err := RewriteMetadataFileURLs(body, "sample-project", "http://proxy.local", "/pypi/")
	if err != nil {
		t.Fatal(err)
	}

	var got struct {
		URLs []ReleaseFile `json:"urls"`
	}
	if err := json.Unmarshal(rewritten, &got); err != nil {
		t.Fatal(err)
	}
	want := "http://proxy.local/pypi/sample-project/1.0.0/files/_external/https/files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl"
	if got.URLs[0].URL != want {
		t.Fatalf("file URL = %q, want %q", got.URLs[0].URL, want)
	}
}

func TestRewriteJSONAPI_RewritesUrls(t *testing.T) {
	body := []byte(`{
		"info": {"version": "1.0.0"},
		"urls": [
			{
				"filename": "sample_project-1.0.0-py3-none-any.whl",
				"url": "https://files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl",
				"digests": {"sha256": "abc"}
			},
			{
				"filename": "sample_project-1.0.0.tar.gz",
				"url": "https://files.pythonhosted.org/packages/source/s/sample/sample_project-1.0.0.tar.gz",
				"digests": {"sha256": "def"}
			}
		]
	}`)

	rewritten, err := RewriteMetadataFileURLs(body, "sample-project", "http://proxy.local", "/pypi/")
	if err != nil {
		t.Fatal(err)
	}

	var got struct {
		URLs []ReleaseFile `json:"urls"`
	}
	if err := json.Unmarshal(rewritten, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.URLs) != 2 {
		t.Fatalf("urls length = %d, want 2", len(got.URLs))
	}
	wantPrefix := "http://proxy.local/pypi/sample-project/1.0.0/files/_external/https/files.pythonhosted.org/"
	for i, entry := range got.URLs {
		if !strings.HasPrefix(entry.URL, wantPrefix) {
			t.Fatalf("urls[%d].url = %q, want prefix %q", i, entry.URL, wantPrefix)
		}
	}
}

func TestRewriteJSONAPI_RewritesReleases(t *testing.T) {
	body := []byte(`{
		"info": {"version": "1.0.0"},
		"releases": {
			"0.9.0": [{
				"filename": "sample_project-0.9.0-py3-none-any.whl",
				"url": "https://files.pythonhosted.org/packages/py3/s/sample/sample_project-0.9.0-py3-none-any.whl",
				"digests": {"sha256": "old-wheel"}
			}],
			"1.0.0": [
				{
					"filename": "sample_project-1.0.0-py3-none-any.whl",
					"url": "https://files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl",
					"digests": {"sha256": "new-wheel"}
				},
				{
					"filename": "sample_project-1.0.0.tar.gz",
					"url": "https://files.pythonhosted.org/packages/source/s/sample/sample_project-1.0.0.tar.gz",
					"digests": {"sha256": "new-sdist"}
				}
			]
		}
	}`)

	rewritten, err := RewriteMetadataFileURLs(body, "sample-project", "http://proxy.local", "/pypi/")
	if err != nil {
		t.Fatal(err)
	}

	var got struct {
		Releases map[string][]ReleaseFile `json:"releases"`
	}
	if err := json.Unmarshal(rewritten, &got); err != nil {
		t.Fatal(err)
	}
	for version, files := range got.Releases {
		wantPrefix := "http://proxy.local/pypi/sample-project/" + version + "/files/_external/https/files.pythonhosted.org/"
		for i, file := range files {
			if !strings.HasPrefix(file.URL, wantPrefix) {
				t.Fatalf("releases[%q][%d].url = %q, want prefix %q", version, i, file.URL, wantPrefix)
			}
		}
	}
}

func TestRewriteJSONAPI_LeavesNonPythonHosted(t *testing.T) {
	body := []byte(`{
		"info": {"version": "1.0.0"},
		"urls": [
			{
				"filename": "vendor-sample-1.0.0.zip",
				"url": "https://github.com/example/sample/releases/download/v1.0.0/vendor-sample-1.0.0.zip",
				"digests": {"sha256": "github"}
			},
			{
				"filename": "sample_project-1.0.0-py3-none-any.whl",
				"url": "https://files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl",
				"digests": {"sha256": "phs"}
			}
		]
	}`)

	rewritten, err := RewriteMetadataFileURLs(body, "sample-project", "http://proxy.local", "/pypi/")
	if err != nil {
		t.Fatal(err)
	}

	var got struct {
		URLs []ReleaseFile `json:"urls"`
	}
	if err := json.Unmarshal(rewritten, &got); err != nil {
		t.Fatal(err)
	}
	if got.URLs[0].URL != "https://github.com/example/sample/releases/download/v1.0.0/vendor-sample-1.0.0.zip" {
		t.Fatalf("non-pythonhosted URL should be left alone, got %q", got.URLs[0].URL)
	}
	wantPrefix := "http://proxy.local/pypi/sample-project/1.0.0/files/_external/https/files.pythonhosted.org/"
	if !strings.HasPrefix(got.URLs[1].URL, wantPrefix) {
		t.Fatalf("pythonhosted URL should be rewritten, got %q", got.URLs[1].URL)
	}
}

func TestRewriteJSONAPI_Idempotent(t *testing.T) {
	body := []byte(`{
		"info": {"version": "1.0.0"},
		"releases": {
			"1.0.0": [{
				"filename": "sample_project-1.0.0-py3-none-any.whl",
				"url": "https://files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl",
				"digests": {"sha256": "abc"}
			}]
		},
		"urls": [{
			"filename": "sample_project-1.0.0-py3-none-any.whl",
			"url": "https://files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl",
			"digests": {"sha256": "abc"}
		}]
	}`)

	first, err := RewriteMetadataFileURLs(body, "sample-project", "http://proxy.local", "/pypi/")
	if err != nil {
		t.Fatal(err)
	}
	second, err := RewriteMetadataFileURLs(first, "sample-project", "http://proxy.local", "/pypi/")
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatalf("rewrite should be idempotent\nfirst:  %s\nsecond: %s", first, second)
	}
	if strings.Contains(string(second), "_external/http/proxy.local") {
		t.Fatalf("idempotent rewrite double-prefixed proxy host: %s", second)
	}
}

func TestRewriteJSONAPI_PreservesDigests(t *testing.T) {
	body := []byte(`{
		"info": {"version": "1.0.0"},
		"urls": [{
			"filename": "sample_project-1.0.0-py3-none-any.whl",
			"url": "https://files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl",
			"digests": {"sha256": "abc123", "md5": "deadbeef", "blake2b_256": "feedface"},
			"md5_digest": "deadbeef",
			"requires_python": ">=3.8",
			"upload_time": "2026-05-01T12:00:00",
			"upload_time_iso_8601": "2026-05-01T12:00:00.123456Z",
			"yanked": false,
			"yanked_reason": null,
			"size": 12345,
			"packagetype": "bdist_wheel",
			"python_version": "py3"
		}]
	}`)

	rewritten, err := RewriteMetadataFileURLs(body, "sample-project", "http://proxy.local", "/pypi/")
	if err != nil {
		t.Fatal(err)
	}

	var got struct {
		URLs []map[string]json.RawMessage `json:"urls"`
	}
	if err := json.Unmarshal(rewritten, &got); err != nil {
		t.Fatal(err)
	}
	entry := got.URLs[0]
	preserved := []string{
		"digests",
		"md5_digest",
		"requires_python",
		"upload_time",
		"upload_time_iso_8601",
		"yanked",
		"yanked_reason",
		"size",
		"packagetype",
		"python_version",
		"filename",
	}
	for _, field := range preserved {
		if _, ok := entry[field]; !ok {
			t.Fatalf("rewritten urls[0] missing field %q", field)
		}
	}

	// Cross-check the original payload's preserved fields are semantically
	// unchanged in the rewritten body. We compare the compact JSON form of
	// each field's value because re-marshalling collapses any pretty-printed
	// whitespace the upstream may have included.
	var original struct {
		URLs []map[string]json.RawMessage `json:"urls"`
	}
	if err := json.Unmarshal(body, &original); err != nil {
		t.Fatal(err)
	}
	originalEntry := original.URLs[0]
	for _, field := range preserved {
		var gotBuf bytes.Buffer
		if err := json.Compact(&gotBuf, entry[field]); err != nil {
			t.Fatalf("compact rewritten %q: %v", field, err)
		}
		var wantBuf bytes.Buffer
		if err := json.Compact(&wantBuf, originalEntry[field]); err != nil {
			t.Fatalf("compact original %q: %v", field, err)
		}
		if gotBuf.String() != wantBuf.String() {
			t.Fatalf("field %q changed: got %s, want %s", field, gotBuf.String(), wantBuf.String())
		}
	}
}

func TestRewriteSimpleJSON_RewritesFileURLs(t *testing.T) {
	body := []byte(`{
		"meta": {"api-version": "1.0"},
		"name": "sample-project",
		"files": [
			{
				"filename": "sample_project-1.0.0-py3-none-any.whl",
				"url": "https://files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl",
				"hashes": {"sha256": "abc"}
			},
			{
				"filename": "sample_project-1.0.0.tar.gz",
				"url": "https://files.pythonhosted.org/packages/source/s/sample/sample_project-1.0.0.tar.gz",
				"hashes": {"sha256": "def"}
			}
		]
	}`)

	rewritten, err := RewriteSimpleJSONMetadataFileURLs(body, "sample-project", "http://proxy.local", "/pypi/")
	if err != nil {
		t.Fatal(err)
	}

	var got struct {
		Files []struct {
			URL string `json:"url"`
		} `json:"files"`
	}
	if err := json.Unmarshal(rewritten, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Files) != 2 {
		t.Fatalf("files length = %d, want 2", len(got.Files))
	}
	wantPrefix := "http://proxy.local/pypi/sample-project/1.0.0/files/_external/https/files.pythonhosted.org/"
	for i, file := range got.Files {
		if !strings.HasPrefix(file.URL, wantPrefix) {
			t.Fatalf("files[%d].url = %q, want prefix %q", i, file.URL, wantPrefix)
		}
	}
}

// TestRewriteSimpleJSON_RewritesProvenanceURL pins the PEP 740 contract
// that `provenance` URLs in the JSON simple index get routed through
// the proxy alongside the file `url`. Without this rewrite, a client
// fetching a Sigstore attestation would bypass vouch entirely (the
// upstream provenance URL points at pypi.org/integrity/...), breaking
// air-gapped deploys and leaving provenance fetches out of the audit
// log.
func TestRewriteSimpleJSON_RewritesProvenanceURL(t *testing.T) {
	body := []byte(`{
		"meta": {"api-version": "1.0"},
		"name": "sample-project",
		"files": [
			{
				"filename": "sample_project-1.0.0-py3-none-any.whl",
				"url": "https://files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl",
				"hashes": {"sha256": "abc"},
				"provenance": "https://pypi.org/integrity/sample-project/1.0.0/sample_project-1.0.0-py3-none-any.whl/provenance"
			}
		]
	}`)

	rewritten, err := RewriteSimpleJSONMetadataFileURLs(body, "sample-project", "http://proxy.local", "/pypi/")
	if err != nil {
		t.Fatal(err)
	}

	var got struct {
		Files []struct {
			URL        string `json:"url"`
			Provenance string `json:"provenance"`
		} `json:"files"`
	}
	if err := json.Unmarshal(rewritten, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Files) != 1 {
		t.Fatalf("files length = %d, want 1", len(got.Files))
	}
	wantPrefix := "http://proxy.local/pypi/sample-project/1.0.0/files/_external/https/pypi.org/"
	if !strings.HasPrefix(got.Files[0].Provenance, wantPrefix) {
		t.Fatalf("provenance = %q, want prefix %q (upstream URL must not leak)", got.Files[0].Provenance, wantPrefix)
	}
	if strings.Contains(got.Files[0].Provenance, "https://pypi.org/") && !strings.HasPrefix(got.Files[0].Provenance, "http://proxy.local/") {
		t.Fatalf("provenance still points directly at upstream: %q", got.Files[0].Provenance)
	}
}

func TestRewriteSimpleJSON_PreservesHashes(t *testing.T) {
	body := []byte(`{
		"meta": {"api-version": "1.0"},
		"name": "sample-project",
		"files": [{
			"filename": "sample_project-1.0.0-py3-none-any.whl",
			"url": "https://files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl",
			"hashes": {"sha256": "abc123", "blake2b_256": "feedface", "md5": "deadbeef"}
		}]
	}`)

	rewritten, err := RewriteSimpleJSONMetadataFileURLs(body, "sample-project", "http://proxy.local", "/pypi/")
	if err != nil {
		t.Fatal(err)
	}

	var got struct {
		Files []map[string]json.RawMessage `json:"files"`
	}
	if err := json.Unmarshal(rewritten, &got); err != nil {
		t.Fatal(err)
	}
	var original struct {
		Files []map[string]json.RawMessage `json:"files"`
	}
	if err := json.Unmarshal(body, &original); err != nil {
		t.Fatal(err)
	}

	var gotBuf, wantBuf bytes.Buffer
	if err := json.Compact(&gotBuf, got.Files[0]["hashes"]); err != nil {
		t.Fatal(err)
	}
	if err := json.Compact(&wantBuf, original.Files[0]["hashes"]); err != nil {
		t.Fatal(err)
	}
	if gotBuf.String() != wantBuf.String() {
		t.Fatalf("hashes changed: got %s, want %s", gotBuf.String(), wantBuf.String())
	}
}

func TestRewriteSimpleJSON_PreservesYanked(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{
			name: "yanked-false",
			body: `{"meta":{"api-version":"1.0"},"name":"sample-project","files":[{"filename":"sample_project-1.0.0-py3-none-any.whl","url":"https://files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl","hashes":{"sha256":"abc"},"yanked":false}]}`,
		},
		{
			name: "yanked-true",
			body: `{"meta":{"api-version":"1.0"},"name":"sample-project","files":[{"filename":"sample_project-1.0.0-py3-none-any.whl","url":"https://files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl","hashes":{"sha256":"abc"},"yanked":true}]}`,
		},
		{
			name: "yanked-string-reason",
			body: `{"meta":{"api-version":"1.0"},"name":"sample-project","files":[{"filename":"sample_project-1.0.0-py3-none-any.whl","url":"https://files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl","hashes":{"sha256":"abc"},"yanked":"critical bug, see CVE-2026-0001"}]}`,
		},
		{
			name: "yanked-absent",
			body: `{"meta":{"api-version":"1.0"},"name":"sample-project","files":[{"filename":"sample_project-1.0.0-py3-none-any.whl","url":"https://files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl","hashes":{"sha256":"abc"}}]}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rewritten, err := RewriteSimpleJSONMetadataFileURLs([]byte(tc.body), "sample-project", "http://proxy.local", "/pypi/")
			if err != nil {
				t.Fatal(err)
			}

			var got struct {
				Files []map[string]json.RawMessage `json:"files"`
			}
			if err := json.Unmarshal(rewritten, &got); err != nil {
				t.Fatal(err)
			}
			var original struct {
				Files []map[string]json.RawMessage `json:"files"`
			}
			if err := json.Unmarshal([]byte(tc.body), &original); err != nil {
				t.Fatal(err)
			}

			originalYanked, hadYanked := original.Files[0]["yanked"]
			gotYanked, hasYanked := got.Files[0]["yanked"]
			if hadYanked != hasYanked {
				t.Fatalf("yanked presence changed: had=%v, has=%v", hadYanked, hasYanked)
			}
			if hadYanked {
				var gotBuf, wantBuf bytes.Buffer
				if err := json.Compact(&gotBuf, gotYanked); err != nil {
					t.Fatal(err)
				}
				if err := json.Compact(&wantBuf, originalYanked); err != nil {
					t.Fatal(err)
				}
				if gotBuf.String() != wantBuf.String() {
					t.Fatalf("yanked changed: got %s, want %s", gotBuf.String(), wantBuf.String())
				}
			}
		})
	}
}

func TestRewriteSimpleJSON_PreservesCoreMetadata(t *testing.T) {
	body := []byte(`{
		"meta": {"api-version": "1.0"},
		"name": "sample-project",
		"files": [
			{
				"filename": "sample_project-1.0.0-py3-none-any.whl",
				"url": "https://files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl",
				"hashes": {"sha256": "abc"},
				"core-metadata": {"sha256": "metadatahash"},
				"requires-python": ">=3.8"
			},
			{
				"filename": "sample_project-1.0.0.tar.gz",
				"url": "https://files.pythonhosted.org/packages/source/s/sample/sample_project-1.0.0.tar.gz",
				"hashes": {"sha256": "def"},
				"dist-info-metadata": false
			},
			{
				"filename": "sample_project-1.0.0-cp39-cp39-linux_x86_64.whl",
				"url": "https://files.pythonhosted.org/packages/cp39/s/sample/sample_project-1.0.0-cp39-cp39-linux_x86_64.whl",
				"hashes": {"sha256": "ghi"},
				"core-metadata": false
			}
		]
	}`)

	rewritten, err := RewriteSimpleJSONMetadataFileURLs(body, "sample-project", "http://proxy.local", "/pypi/")
	if err != nil {
		t.Fatal(err)
	}

	var got struct {
		Files []map[string]json.RawMessage `json:"files"`
	}
	if err := json.Unmarshal(rewritten, &got); err != nil {
		t.Fatal(err)
	}
	var original struct {
		Files []map[string]json.RawMessage `json:"files"`
	}
	if err := json.Unmarshal(body, &original); err != nil {
		t.Fatal(err)
	}

	preserved := []string{"core-metadata", "dist-info-metadata", "requires-python", "hashes", "filename"}
	for i, gotFile := range got.Files {
		origFile := original.Files[i]
		for _, field := range preserved {
			origVal, hadField := origFile[field]
			gotVal, hasField := gotFile[field]
			if hadField != hasField {
				t.Fatalf("files[%d] field %q presence changed: had=%v, has=%v", i, field, hadField, hasField)
			}
			if !hadField {
				continue
			}
			var gotBuf, wantBuf bytes.Buffer
			if err := json.Compact(&gotBuf, gotVal); err != nil {
				t.Fatal(err)
			}
			if err := json.Compact(&wantBuf, origVal); err != nil {
				t.Fatal(err)
			}
			if gotBuf.String() != wantBuf.String() {
				t.Fatalf("files[%d] field %q changed: got %s, want %s", i, field, gotBuf.String(), wantBuf.String())
			}
		}
	}
}

func TestRewriteSimpleJSON_PreservesMeta(t *testing.T) {
	body := []byte(`{
		"meta": {"api-version": "1.1", "_last-serial": 1234567},
		"name": "sample-project",
		"files": [{
			"filename": "sample_project-1.0.0-py3-none-any.whl",
			"url": "https://files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl",
			"hashes": {"sha256": "abc"}
		}]
	}`)

	rewritten, err := RewriteSimpleJSONMetadataFileURLs(body, "sample-project", "http://proxy.local", "/pypi/")
	if err != nil {
		t.Fatal(err)
	}

	var got struct {
		Meta map[string]json.RawMessage `json:"meta"`
		Name string                     `json:"name"`
	}
	if err := json.Unmarshal(rewritten, &got); err != nil {
		t.Fatal(err)
	}
	if got.Name != "sample-project" {
		t.Fatalf("name = %q, want sample-project", got.Name)
	}
	var apiVersion string
	if err := json.Unmarshal(got.Meta["api-version"], &apiVersion); err != nil {
		t.Fatal(err)
	}
	if apiVersion != "1.1" {
		t.Fatalf("meta.api-version = %q, want 1.1", apiVersion)
	}
	if _, ok := got.Meta["_last-serial"]; !ok {
		t.Fatalf("meta._last-serial missing from rewritten body")
	}
}

func TestRewriteSimpleJSON_LeavesNonPythonHosted(t *testing.T) {
	body := []byte(`{
		"meta": {"api-version": "1.0"},
		"name": "sample-project",
		"files": [
			{
				"filename": "vendor-sample-1.0.0.zip",
				"url": "https://github.com/example/sample/releases/download/v1.0.0/vendor-sample-1.0.0.zip",
				"hashes": {"sha256": "github"}
			},
			{
				"filename": "sample_project-1.0.0-py3-none-any.whl",
				"url": "https://files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl",
				"hashes": {"sha256": "phs"}
			}
		]
	}`)

	rewritten, err := RewriteSimpleJSONMetadataFileURLs(body, "sample-project", "http://proxy.local", "/pypi/")
	if err != nil {
		t.Fatal(err)
	}

	var got struct {
		Files []struct {
			URL string `json:"url"`
		} `json:"files"`
	}
	if err := json.Unmarshal(rewritten, &got); err != nil {
		t.Fatal(err)
	}
	// The github.com URL should pass through unchanged because the filename
	// doesn't match the package distribution naming convention so the
	// rewriter can't safely identify a version.
	if got.Files[0].URL != "https://github.com/example/sample/releases/download/v1.0.0/vendor-sample-1.0.0.zip" {
		t.Fatalf("non-pythonhosted URL changed: %q", got.Files[0].URL)
	}
	wantPrefix := "http://proxy.local/pypi/sample-project/1.0.0/files/_external/https/files.pythonhosted.org/"
	if !strings.HasPrefix(got.Files[1].URL, wantPrefix) {
		t.Fatalf("pythonhosted URL should be rewritten, got %q", got.Files[1].URL)
	}
}

func TestRewriteSimpleJSON_Idempotent(t *testing.T) {
	body := []byte(`{
		"meta": {"api-version": "1.0"},
		"name": "sample-project",
		"files": [
			{
				"filename": "sample_project-1.0.0-py3-none-any.whl",
				"url": "https://files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl",
				"hashes": {"sha256": "abc"},
				"yanked": false,
				"requires-python": ">=3.8",
				"core-metadata": {"sha256": "metahash"}
			},
			{
				"filename": "sample_project-1.0.0.tar.gz",
				"url": "https://files.pythonhosted.org/packages/source/s/sample/sample_project-1.0.0.tar.gz",
				"hashes": {"sha256": "def"}
			}
		]
	}`)

	first, err := RewriteSimpleJSONMetadataFileURLs(body, "sample-project", "http://proxy.local", "/pypi/")
	if err != nil {
		t.Fatal(err)
	}
	second, err := RewriteSimpleJSONMetadataFileURLs(first, "sample-project", "http://proxy.local", "/pypi/")
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatalf("rewrite should be idempotent\nfirst:  %s\nsecond: %s", first, second)
	}
	if strings.Contains(string(second), "_external/http/proxy.local") {
		t.Fatalf("idempotent rewrite double-prefixed proxy host: %s", second)
	}
}

func TestRewriteSimpleMetadataFileURLs(t *testing.T) {
	body := []byte(`<!DOCTYPE html>
<html><body>
<a href="https://files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl#sha256=abc">sample_project-1.0.0-py3-none-any.whl</a>
<a href="https://example.invalid/not-a-dist.txt">not-a-dist.txt</a>
</body></html>`)

	rewritten, err := RewriteSimpleMetadataFileURLs(body, "sample-project", "http://proxy.local", "/pypi/")
	if err != nil {
		t.Fatal(err)
	}
	got := string(rewritten)
	want := `http://proxy.local/pypi/sample-project/1.0.0/files/_external/https/files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl#sha256=abc`
	if !strings.Contains(got, want) {
		t.Fatalf("rewritten simple metadata missing %q:\n%s", want, got)
	}
	if !strings.Contains(got, "https://example.invalid/not-a-dist.txt") {
		t.Fatalf("non-distribution URL should be left alone:\n%s", got)
	}
}

// TestRewriteSimpleMetadataFileURLs_RewritesProvenanceAttr pins the
// PEP 740 contract for the HTML simple form. data-provenance on an <a>
// tag points at the Sigstore attestation hosted at pypi.org/integrity/...
// — without the rewrite the client fetches it directly, bypassing the
// proxy (defeating air-gapped deploys and missing the audit signal).
// Same vector as the JSON form, different markup.
func TestRewriteSimpleMetadataFileURLs_RewritesProvenanceAttr(t *testing.T) {
	body := []byte(`<!DOCTYPE html>
<html><body>
<a href="https://files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl#sha256=abc"
   data-provenance="https://pypi.org/integrity/sample-project/1.0.0/sample_project-1.0.0-py3-none-any.whl/provenance">sample_project-1.0.0-py3-none-any.whl</a>
</body></html>`)

	rewritten, err := RewriteSimpleMetadataFileURLs(body, "sample-project", "http://proxy.local", "/pypi/")
	if err != nil {
		t.Fatal(err)
	}
	got := string(rewritten)
	wantProv := `http://proxy.local/pypi/sample-project/1.0.0/files/_external/https/pypi.org/integrity/sample-project/1.0.0/sample_project-1.0.0-py3-none-any.whl/provenance`
	if !strings.Contains(got, wantProv) {
		t.Fatalf("data-provenance not rewritten; want %q in:\n%s", wantProv, got)
	}
	if strings.Contains(got, `data-provenance="https://pypi.org/integrity/`) {
		t.Fatalf("data-provenance still pointing at upstream:\n%s", got)
	}
}

func TestCoreMetadataDistributionFromSimpleJSON(t *testing.T) {
	body := []byte(`{
		"meta": {"api-version": "1.1"},
		"name": "sample-project",
		"files": [
			{
				"filename": "sample_project-1.0.0.tar.gz",
				"url": "https://files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0.tar.gz",
				"hashes": {"sha256": "tarhash"},
				"core-metadata": false,
				"upload-time": "2026-05-01T12:00:00.123456Z"
			},
			{
				"filename": "sample_project-1.0.0-py3-none-any.whl",
				"url": "https://files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl",
				"hashes": {"sha256": "wheelhash"},
				"core-metadata": {"sha256": "METADATAHASH"},
				"upload-time": "2026-05-01T12:00:01.789Z"
			}
		]
	}`)
	adapter := NewAdapter("/pypi/")
	req := core.PackageRequest{
		Ecosystem: "pypi",
		Name:      "sample-project",
		Version:   "1.0.0",
		Kind:      core.RequestKindBlob,
		Method:    http.MethodGet,
		Path:      "/pypi/sample-project/1.0.0/files/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl.metadata",
	}

	got, err := adapter.DistributionMetadata(body, req)
	if err != nil {
		t.Fatal(err)
	}
	if got.Hash.SHA256 != "metadatahash" {
		t.Fatalf("metadata sha256 = %q, want metadatahash (lower-cased)", got.Hash.SHA256)
	}
	if got.NativeDigest != "sha256:metadatahash" {
		t.Fatalf("native digest = %q, want sha256:metadatahash", got.NativeDigest)
	}
	wantTime := time.Date(2026, 5, 1, 12, 0, 1, 789000000, time.UTC)
	if got.PublishedAt == nil || !got.PublishedAt.Equal(wantTime) {
		t.Fatalf("published time = %v, want %v", got.PublishedAt, wantTime)
	}
}

func TestCoreMetadataDistributionFallsBackToDistInfoMetadata(t *testing.T) {
	body := []byte(`{
		"files": [
			{
				"filename": "sample_project-1.0.0-py3-none-any.whl",
				"hashes": {"sha256": "wheelhash"},
				"dist-info-metadata": {"sha256": "legacymetahash"},
				"upload-time": "2026-05-01T12:00:00Z"
			}
		]
	}`)
	adapter := NewAdapter("/pypi/")
	req := core.PackageRequest{
		Ecosystem: "pypi",
		Name:      "sample-project",
		Version:   "1.0.0",
		Kind:      core.RequestKindBlob,
		Path:      "/pypi/sample-project/1.0.0/files/packages/sample_project-1.0.0-py3-none-any.whl.metadata",
	}
	got, err := adapter.DistributionMetadata(body, req)
	if err != nil {
		t.Fatal(err)
	}
	if got.Hash.SHA256 != "legacymetahash" {
		t.Fatalf("falling back to dist-info-metadata: got %q, want legacymetahash", got.Hash.SHA256)
	}
}

func TestCoreMetadataDistributionAbsentReturnsEmpty(t *testing.T) {
	body := []byte(`{
		"files": [
			{
				"filename": "sample_project-1.0.0-py3-none-any.whl",
				"hashes": {"sha256": "wheelhash"},
				"core-metadata": false,
				"upload-time": "2026-05-01T12:00:00Z"
			}
		]
	}`)
	adapter := NewAdapter("/pypi/")
	req := core.PackageRequest{
		Ecosystem: "pypi",
		Name:      "sample-project",
		Version:   "1.0.0",
		Kind:      core.RequestKindBlob,
		Path:      "/pypi/sample-project/1.0.0/files/packages/sample_project-1.0.0-py3-none-any.whl.metadata",
	}
	got, err := adapter.DistributionMetadata(body, req)
	if err != nil {
		t.Fatal(err)
	}
	if got.Hash.SHA256 != "" || got.NativeDigest != "" {
		t.Fatalf("expected empty digest when core-metadata is false, got %+v", got)
	}
}

func TestDistributionMetadata(t *testing.T) {
	body := []byte(`{
		"releases": {
			"1.0.0": [{
				"filename": "sample_project-1.0.0-py3-none-any.whl",
				"url": "https://files.pythonhosted.org/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl",
				"digests": {"sha256": "ABC123"},
				"upload_time_iso_8601": "2026-05-01T12:00:00.123456Z"
			}]
		}
	}`)
	adapter := NewAdapter("/pypi/")
	req := core.PackageRequest{
		Ecosystem: "pypi",
		Name:      "sample-project",
		Version:   "1.0.0",
		Kind:      core.RequestKindBlob,
		Method:    http.MethodGet,
		Path:      "/pypi/sample-project/1.0.0/files/packages/py3/s/sample/sample_project-1.0.0-py3-none-any.whl",
	}

	got, err := adapter.DistributionMetadata(body, req)
	if err != nil {
		t.Fatal(err)
	}
	wantTime := time.Date(2026, 5, 1, 12, 0, 0, 123456000, time.UTC)
	if got.PublishedAt == nil || !got.PublishedAt.Equal(wantTime) {
		t.Fatalf("published time = %v, want %v", got.PublishedAt, wantTime)
	}
	if got.NativeDigest != "sha256:abc123" || got.Hash.SHA256 != "abc123" {
		t.Fatalf("unexpected distribution metadata: %+v", got)
	}
}
