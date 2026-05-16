package cache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"time"

	"github.com/timreynolds/vouch/internal/core"
	otelpkg "github.com/timreynolds/vouch/internal/otel"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"gocloud.dev/blob"
	"gocloud.dev/gcerrors"
)

func packageAttrs(req core.PackageRequest) []attribute.KeyValue {
	return []attribute.KeyValue{
		attribute.String("vouch.ecosystem", req.Ecosystem),
		attribute.String("vouch.package", req.Name),
		attribute.String("vouch.version", req.Version),
	}
}

// BlobStore is a Store backed by a gocloud.dev *blob.Bucket. Any driver
// registered with the Go CDK (file, mem, s3, gcs, azure) can back it.
type BlobStore struct {
	bucket *blob.Bucket
}

// NewBlobStore wraps an already-open bucket. Caller must call Close on the
// resulting BlobStore (which closes the bucket).
func NewBlobStore(bucket *blob.Bucket) *BlobStore {
	return &BlobStore{bucket: bucket}
}

// openBucket is the function used by OpenBlobStore to open a *blob.Bucket
// from a gocloud.dev URL. It defaults to blob.OpenBucket but can be
// replaced (e.g. by build-tagged code in s3_logger_cloud.go) to install
// scheme-specific wrappers before falling back to the default mux.
var openBucket = blob.OpenBucket

// OpenBlobStore opens a bucket from a gocloud.dev URL ("file:///...",
// "s3://bucket", "gs://bucket", "azblob://container", "mem://").
func OpenBlobStore(ctx context.Context, bucketURL string) (*BlobStore, error) {
	if bucketURL == "" {
		return nil, fmt.Errorf("cache: bucket URL is required")
	}
	bucket, err := openBucket(ctx, bucketURL)
	if err != nil {
		return nil, fmt.Errorf("cache: open bucket %q: %w", bucketURL, err)
	}
	return NewBlobStore(bucket), nil
}

func (s *BlobStore) Close() error {
	if s == nil || s.bucket == nil {
		return nil
	}
	return s.bucket.Close()
}

func (s *BlobStore) GetMetadata(ctx context.Context, req core.PackageRequest, now time.Time) (*core.Artifact, bool, error) {
	ctx, span := otel.Tracer(otelpkg.TracerName).Start(ctx, "cache.get_metadata")
	defer span.End()
	span.SetAttributes(packageAttrs(req)...)

	data, ok, err := s.read(ctx, metadataKey(req))
	if err != nil || !ok {
		span.SetAttributes(attribute.Bool("cache.hit", false))
		if err != nil {
			span.RecordError(err)
		}
		return nil, false, err
	}
	var sidecar metadataSidecar
	if err := json.Unmarshal(data, &sidecar); err != nil {
		// Legacy entries written under the old metadataRecord format are
		// not parseable as a sidecar — treat as a miss; they will re-warm
		// on the next request.
		span.SetAttributes(attribute.Bool("cache.hit", false))
		return nil, false, nil
	}
	if sidecar.BodySHA256 == "" {
		// Missing body pointer — legacy or malformed entry. Treat as miss.
		span.SetAttributes(attribute.Bool("cache.hit", false))
		return nil, false, nil
	}
	if !sidecar.ExpiresAt.IsZero() && !now.Before(sidecar.ExpiresAt) {
		span.SetAttributes(attribute.Bool("cache.hit", false))
		return nil, false, nil
	}
	body, ok, err := s.readMetadataBody(ctx, metadataBodyKey(sidecar.BodySHA256))
	if err != nil || !ok {
		span.SetAttributes(attribute.Bool("cache.hit", false))
		if err != nil {
			span.RecordError(err)
		}
		return nil, false, err
	}
	span.SetAttributes(attribute.Bool("cache.hit", true))
	return sidecar.Artifact.toArtifact(req, body), true, nil
}

func (s *BlobStore) PutMetadata(ctx context.Context, artifact *core.Artifact, ttl time.Duration, now time.Time) error {
	if artifact == nil {
		return nil
	}
	if artifact.StatusCode < 200 || artifact.StatusCode >= 300 {
		return nil
	}
	ctx, span := otel.Tracer(otelpkg.TracerName).Start(ctx, "cache.put_metadata")
	defer span.End()
	span.SetAttributes(packageAttrs(artifact.Request)...)

	bodySHA := sha256Hex(artifact.Body)
	if err := s.bucket.WriteAll(ctx, metadataBodyKey(bodySHA), artifact.Body, nil); err != nil {
		span.RecordError(err)
		return err
	}
	sidecar := metadataSidecar{
		Artifact:   newArtifactRecord(artifact),
		BodySHA256: bodySHA,
		ExpiresAt:  now.Add(ttl).UTC(),
	}
	data, err := json.Marshal(sidecar)
	if err != nil {
		span.RecordError(err)
		return err
	}
	if err := s.bucket.WriteAll(ctx, metadataKey(artifact.Request), data, nil); err != nil {
		span.RecordError(err)
		return err
	}
	return nil
}

func (s *BlobStore) GetBlob(ctx context.Context, req core.PackageRequest, expectedNativeDigest string) (*core.Artifact, bool, error) {
	if expectedNativeDigest == "" {
		return nil, false, nil
	}
	ctx, span := otel.Tracer(otelpkg.TracerName).Start(ctx, "cache.get_blob")
	defer span.End()
	span.SetAttributes(packageAttrs(req)...)
	hit := false
	defer func() { span.SetAttributes(attribute.Bool("cache.hit", hit)) }()

	indexData, ok, err := s.read(ctx, blobIndexKey(req))
	if err != nil || !ok {
		if err != nil {
			span.RecordError(err)
		}
		return nil, false, err
	}
	var index blobIndexRecord
	if err := json.Unmarshal(indexData, &index); err != nil {
		return nil, false, err
	}
	if index.SHA256 == "" || index.NativeDigest != expectedNativeDigest {
		return nil, false, nil
	}

	bodyFile, bodySize, actual, ok, err := s.spoolBlobBody(ctx, blobBodyKey(index.SHA256))
	if err != nil || !ok {
		return nil, false, err
	}
	if actual != index.SHA256 {
		_ = bodyFile.Release()
		return nil, false, fmt.Errorf("cached blob sha256 mismatch: index=%s actual=%s", index.SHA256, actual)
	}

	sidecarData, ok, err := s.read(ctx, blobSidecarKey(index.SHA256))
	if err != nil || !ok {
		_ = bodyFile.Release()
		return nil, false, err
	}
	var record artifactRecord
	if err := json.Unmarshal(sidecarData, &record); err != nil {
		_ = bodyFile.Release()
		return nil, false, err
	}
	if record.SHA256 != index.SHA256 || record.NativeDigest != index.NativeDigest {
		_ = bodyFile.Release()
		return nil, false, nil
	}
	hit = true
	artifact := record.toArtifact(req, nil)
	artifact.BodyFile = bodyFile
	artifact.SizeBytes = bodySize
	return artifact, true, nil
}

func (s *BlobStore) PutBlob(ctx context.Context, artifact *core.Artifact) error {
	if artifact == nil {
		return nil
	}
	if artifact.StatusCode < 200 || artifact.StatusCode >= 300 {
		return nil
	}
	ctx, span := otel.Tracer(otelpkg.TracerName).Start(ctx, "cache.put_blob")
	defer span.End()
	span.SetAttributes(packageAttrs(artifact.Request)...)

	if artifact.SHA256 == "" {
		err := fmt.Errorf("cannot cache blob without sha256")
		span.RecordError(err)
		return err
	}
	if artifact.NativeDigest == "" {
		err := fmt.Errorf("cannot cache blob without native digest")
		span.RecordError(err)
		return err
	}
	actual, err := artifactSHA256Hex(artifact)
	if err != nil {
		span.RecordError(err)
		return err
	}
	if actual != artifact.SHA256 {
		err := fmt.Errorf("artifact sha256 mismatch: artifact=%s actual=%s", artifact.SHA256, actual)
		span.RecordError(err)
		return err
	}

	sidecar, err := json.Marshal(newArtifactRecord(artifact))
	if err != nil {
		span.RecordError(err)
		return err
	}
	index, err := json.Marshal(blobIndexRecord{
		SHA256:       artifact.SHA256,
		NativeDigest: artifact.NativeDigest,
	})
	if err != nil {
		span.RecordError(err)
		return err
	}

	if err := s.writeArtifactBody(ctx, blobBodyKey(artifact.SHA256), artifact); err != nil {
		span.RecordError(err)
		return err
	}
	if err := s.bucket.WriteAll(ctx, blobSidecarKey(artifact.SHA256), sidecar, nil); err != nil {
		span.RecordError(err)
		return err
	}
	if err := s.bucket.WriteAll(ctx, blobIndexKey(artifact.Request), index, nil); err != nil {
		span.RecordError(err)
		return err
	}
	return nil
}

func (s *BlobStore) read(ctx context.Context, key string) ([]byte, bool, error) {
	data, err := s.bucket.ReadAll(ctx, key)
	if err != nil {
		if isNotFound(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return data, true, nil
}

// readMetadataBody streams the body via NewReader (rather than ReadAll)
// so the gocloud driver doesn't materialize an extra intermediate buffer.
// The single io.ReadAll allocation here is the same memory the caller
// would allocate anyway to hand to the rewriter.
func (s *BlobStore) readMetadataBody(ctx context.Context, key string) ([]byte, bool, error) {
	reader, err := s.bucket.NewReader(ctx, key, nil)
	if err != nil {
		if isNotFound(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer reader.Close()
	body, err := io.ReadAll(reader)
	if err != nil {
		return nil, false, err
	}
	return body, true, nil
}

func (s *BlobStore) spoolBlobBody(ctx context.Context, key string) (*core.BodyFile, int64, string, bool, error) {
	reader, err := s.bucket.NewReader(ctx, key, nil)
	if err != nil {
		if isNotFound(err) {
			return nil, 0, "", false, nil
		}
		return nil, 0, "", false, err
	}
	defer reader.Close()

	file, err := os.CreateTemp("", "vouch-cache-blob-*")
	if err != nil {
		return nil, 0, "", false, err
	}
	path := file.Name()
	hash := sha256.New()
	size, copyErr := io.Copy(io.MultiWriter(file, hash), reader)
	closeErr := file.Close()
	if copyErr != nil {
		_ = os.Remove(path)
		return nil, 0, "", false, copyErr
	}
	if closeErr != nil {
		_ = os.Remove(path)
		return nil, 0, "", false, closeErr
	}
	return core.NewBodyFile(path, true), size, hex.EncodeToString(hash.Sum(nil)), true, nil
}

func (s *BlobStore) writeArtifactBody(ctx context.Context, key string, artifact *core.Artifact) error {
	reader, err := artifact.OpenBody()
	if err != nil {
		return err
	}
	defer reader.Close()

	writer, err := s.bucket.NewWriter(ctx, key, nil)
	if err != nil {
		return err
	}
	if _, err := io.Copy(writer, reader); err != nil {
		_ = writer.Close()
		return err
	}
	return writer.Close()
}

func artifactSHA256Hex(artifact *core.Artifact) (string, error) {
	reader, err := artifact.OpenBody()
	if err != nil {
		return "", err
	}
	defer reader.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, reader); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func isNotFound(err error) bool {
	return err != nil && gcerrors.Code(err) == gcerrors.NotFound
}

type artifactRecord struct {
	StatusCode   int         `json:"status_code"`
	ContentType  string      `json:"content_type,omitempty"`
	SizeBytes    int64       `json:"size_bytes"`
	SHA256       string      `json:"sha256,omitempty"`
	NativeDigest string      `json:"native_digest,omitempty"`
	Headers      http.Header `json:"headers,omitempty"`
	FetchedAt    time.Time   `json:"fetched_at"`
}

// metadataSidecar is the small JSON record written alongside a raw-bytes
// metadata body. It mirrors the blob cache's split between sidecar and
// body so concurrent readers don't pay the cost of base64-decoding a
// large body embedded inside JSON.
type metadataSidecar struct {
	Artifact   artifactRecord `json:"artifact"`
	BodySHA256 string         `json:"body_sha256"`
	ExpiresAt  time.Time      `json:"expires_at"`
}

type blobIndexRecord struct {
	SHA256       string `json:"sha256"`
	NativeDigest string `json:"native_digest"`
}

func metadataKey(req core.PackageRequest) string {
	// Include Accept in the cache key: PEP 691 lets PyPI clients pick
	// between HTML and JSON Simple at the same URL via Accept. The cached
	// body shape differs per variant, so without this the first request
	// would poison subsequent requests in the other variant.
	return path.Join("metadata", req.Ecosystem, cacheKey(req.Ecosystem, req.Name, req.Path, req.Accept)+".json")
}

func metadataBodyKey(sha string) string {
	prefix := sha
	if len(prefix) > 2 {
		prefix = prefix[:2]
	}
	return path.Join("metadata-bodies", "sha256", prefix, sha)
}

func blobIndexKey(req core.PackageRequest) string {
	return path.Join("index", req.Ecosystem, cacheKey(req.Ecosystem, req.Name, req.Version, req.Path)+".json")
}

func blobBodyKey(sha string) string {
	prefix := sha
	if len(prefix) > 2 {
		prefix = prefix[:2]
	}
	return path.Join("blobs", "sha256", prefix, sha)
}

func blobSidecarKey(sha string) string {
	return blobBodyKey(sha) + ".json"
}

func newArtifactRecord(artifact *core.Artifact) artifactRecord {
	return artifactRecord{
		StatusCode:   artifact.StatusCode,
		ContentType:  artifact.ContentType,
		SizeBytes:    artifact.SizeBytes,
		SHA256:       artifact.SHA256,
		NativeDigest: artifact.NativeDigest,
		Headers:      cloneHeader(artifact.Headers),
		FetchedAt:    artifact.FetchedAt,
	}
}

func (r artifactRecord) toArtifact(req core.PackageRequest, body []byte) *core.Artifact {
	return &core.Artifact{
		Request:      req,
		StatusCode:   r.StatusCode,
		ContentType:  r.ContentType,
		Body:         append([]byte(nil), body...),
		SizeBytes:    int64(len(body)),
		SHA256:       r.SHA256,
		NativeDigest: r.NativeDigest,
		Headers:      cloneHeader(r.Headers),
		FetchedAt:    r.FetchedAt,
	}
}

func cloneHeader(headers http.Header) http.Header {
	if headers == nil {
		return nil
	}
	cloned := make(http.Header, len(headers))
	for name, values := range headers {
		cloned[name] = append([]string(nil), values...)
	}
	return cloned
}

func cacheKey(parts ...string) string {
	hash := sha256.New()
	for _, part := range parts {
		hash.Write([]byte(part))
		hash.Write([]byte{0})
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func sha256Hex(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}
