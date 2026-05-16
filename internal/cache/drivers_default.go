package cache

// Register the file:// and mem:// drivers in the default build so callers
// can pass either as a bucket URL. The s3://, gs://, and azblob:// drivers
// are pulled in only when built with -tags=cloud (see drivers_cloud.go).
import (
	_ "gocloud.dev/blob/fileblob"
	_ "gocloud.dev/blob/memblob"
)
