//go:build cloud

package cache

import (
	"slices"
	"testing"

	"gocloud.dev/blob"
)

func TestCloudBlobDriversRegistered(t *testing.T) {
	schemes := blob.DefaultURLMux().BucketSchemes()
	for _, want := range []string{"s3", "gs", "azblob"} {
		if !slices.Contains(schemes, want) {
			t.Errorf("expected blob driver %q registered with -tags=cloud, got schemes %v", want, schemes)
		}
	}
}
