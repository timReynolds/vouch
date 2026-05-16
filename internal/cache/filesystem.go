package cache

import (
	"fmt"
	"os"

	"gocloud.dev/blob/fileblob"
)

// NewFilesystemStore opens a BlobStore backed by the local filesystem at
// root. It is a thin convenience wrapper around fileblob; for any other
// driver, use OpenBlobStore with a gocloud.dev URL.
func NewFilesystemStore(root string) (*BlobStore, error) {
	if root == "" {
		return nil, fmt.Errorf("cache root is required")
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, err
	}
	bucket, err := fileblob.OpenBucket(root, nil)
	if err != nil {
		return nil, fmt.Errorf("cache: open fileblob at %q: %w", root, err)
	}
	return NewBlobStore(bucket), nil
}
