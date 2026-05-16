//go:build cloud

package cache

// Side-effect imports register cloud blob drivers with gocloud.dev. Enable
// with -tags=cloud at build time. Each driver brings in its provider SDK.
import (
	_ "gocloud.dev/blob/azureblob"
	_ "gocloud.dev/blob/gcsblob"
	_ "gocloud.dev/blob/s3blob"
)
