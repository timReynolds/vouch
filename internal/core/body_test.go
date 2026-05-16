package core

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"unsafe"
)

func TestArtifactCloneShareBody_SharesBytes(t *testing.T) {
	body := []byte("the quick brown fox jumps over the lazy dog")
	original := &Artifact{
		Body:    body,
		Headers: http.Header{"Content-Type": []string{"application/json"}},
	}

	clone := original.CloneShareBody()

	if clone == nil {
		t.Fatalf("CloneShareBody returned nil")
	}
	if len(clone.Body) != len(original.Body) {
		t.Fatalf("clone body length mismatch: got %d want %d", len(clone.Body), len(original.Body))
	}
	// The two slices must refer to the same backing array. Compare
	// the address of the underlying data pointer rather than &Body[0]
	// alone to be explicit about what's being checked.
	if unsafe.SliceData(clone.Body) != unsafe.SliceData(original.Body) {
		t.Fatalf("CloneShareBody should share the underlying byte slice, but did not")
	}
}

func TestArtifactCloneShareBody_IndependentHeaders(t *testing.T) {
	original := &Artifact{
		Body: []byte("payload"),
		Headers: http.Header{
			"Content-Type": []string{"application/json"},
		},
	}

	clone := original.CloneShareBody()

	clone.Headers.Set("X-Test", "added-on-clone")
	clone.Headers.Del("Content-Type")

	if got := original.Headers.Get("X-Test"); got != "" {
		t.Fatalf("mutating clone headers leaked to original: X-Test=%q", got)
	}
	if got := original.Headers.Get("Content-Type"); got != "application/json" {
		t.Fatalf("deleting from clone headers leaked to original: Content-Type=%q", got)
	}
}

func TestArtifactCloneShareBody_RetainsBodyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "blob.bin")
	if err := os.WriteFile(path, []byte("ondisk-payload"), 0o600); err != nil {
		t.Fatalf("write tempfile: %v", err)
	}

	bodyFile := NewBodyFile(path, true)
	original := &Artifact{
		BodyFile: bodyFile,
		Headers:  http.Header{},
	}

	clone := original.CloneShareBody()

	if clone.BodyFile == nil {
		t.Fatalf("CloneShareBody dropped BodyFile reference")
	}
	if clone.BodyFile != original.BodyFile {
		t.Fatalf("CloneShareBody should retain the same BodyFile pointer")
	}

	// Closing the clone should NOT trigger cleanup while the original
	// still holds a reference.
	if err := clone.Close(); err != nil {
		t.Fatalf("closing clone returned error: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("body file removed too early after closing clone: %v", err)
	}

	// Closing the original should now run the cleanup.
	if err := original.Close(); err != nil {
		t.Fatalf("closing original returned error: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("body file should be removed after closing the last holder, got err=%v", err)
	}
}
