//go:build cloud

package cache

// This file installs a custom s3:// URL opener that wraps the AWS SDK
// logger to drop a single class of noise: "Response has no supported
// checksum" warnings emitted by aws-sdk-go-v2 against S3-compatible
// services (e.g. Tigris) that don't return x-amz-checksum-* headers.
//
// Every other Warn/Error is still forwarded, so genuine SDK issues
// remain visible.

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go/logging"
	gcaws "gocloud.dev/aws"
	"gocloud.dev/blob"
	"gocloud.dev/blob/s3blob"
)

// checksumWarningFragments are substrings that identify the harmless
// "no supported checksum" warning emitted on every S3 GET against
// providers that don't return x-amz-checksum-* response headers.
var checksumWarningFragments = []string{
	"Response has no supported checksum",
	"Not validating response payload",
}

// filteringSDKLogger wraps a smithy-go logging.Logger and silences
// messages whose formatted body matches any checksumWarningFragments.
// All other messages are forwarded to inner unchanged.
type filteringSDKLogger struct {
	inner logging.Logger
}

// Logf implements logging.Logger.
func (f filteringSDKLogger) Logf(classification logging.Classification, format string, v ...interface{}) {
	if f.inner == nil {
		return
	}
	msg := fmt.Sprintf(format, v...)
	for _, frag := range checksumWarningFragments {
		if strings.Contains(msg, frag) {
			return
		}
	}
	f.inner.Logf(classification, format, v...)
}

// silentS3Opener is a blob.BucketURLOpener that builds an S3 client
// with a filtering SDK logger before handing off to s3blob.
type silentS3Opener struct{}

// OpenBucketURL replicates the relevant pieces of s3blob.URLOpener but
// wraps the resolved aws.Config's Logger so checksum warnings get
// dropped. It uses gocloud.dev/aws.V2ConfigFromURLParams to honour the
// standard AWS query parameters (region, endpoint, profile, ...) and
// also handles the s3blob-specific options (use_path_style,
// disable_https, ssetype, kmskeyid, accelerate) so behaviour matches
// the upstream URLOpener.
func (silentS3Opener) OpenBucketURL(ctx context.Context, u *url.URL) (*blob.Bucket, error) {
	q := u.Query()
	// gocloud.dev/blob applies the "prefix" and "key" query params at a
	// higher layer (via PrefixedBucket); they must not be forwarded to
	// V2ConfigFromURLParams which would reject them as unknown.
	q.Del("prefix")
	q.Del("key")

	bucketOpts := &s3blob.Options{}
	var clientOpts []func(*s3.Options)

	if v := q.Get("ssetype"); v != "" {
		q.Del("ssetype")
		sseType, err := parseServerSideEncryptionType(v)
		if err != nil {
			return nil, err
		}
		bucketOpts.EncryptionType = sseType
	}
	if v := q.Get("kmskeyid"); v != "" {
		q.Del("kmskeyid")
		bucketOpts.KMSEncryptionID = v
	}
	if v := q.Get("accelerate"); v != "" {
		q.Del("accelerate")
		accel, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("invalid value for \"accelerate\": %w", err)
		}
		clientOpts = append(clientOpts, func(o *s3.Options) { o.UseAccelerate = accel })
	}
	if v := q.Get("disable_https"); v != "" {
		q.Del("disable_https")
		disable, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("invalid value for \"disable_https\": %w", err)
		}
		clientOpts = append(clientOpts, func(o *s3.Options) { o.EndpointOptions.DisableHTTPS = disable })
	}
	for _, key := range []string{"use_path_style", "s3ForcePathStyle"} {
		if v := q.Get(key); v != "" {
			q.Del(key)
			usePath, err := strconv.ParseBool(v)
			if err != nil {
				return nil, fmt.Errorf("invalid value for %q: %w", key, err)
			}
			clientOpts = append(clientOpts, func(o *s3.Options) { o.UsePathStyle = usePath })
		}
	}

	cfg, err := gcaws.V2ConfigFromURLParams(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("open bucket %v: %w", u, err)
	}
	cfg.Logger = filteringSDKLogger{inner: cfg.Logger}
	client := s3.NewFromConfig(cfg, clientOpts...)
	bucketOpts.RequestChecksumCalculation = cfg.RequestChecksumCalculation
	return s3blob.OpenBucketV2(ctx, client, u.Host, bucketOpts)
}

func parseServerSideEncryptionType(value string) (types.ServerSideEncryption, error) {
	for _, sseType := range types.ServerSideEncryptionAes256.Values() {
		if strings.EqualFold(string(sseType), value) {
			return sseType, nil
		}
	}
	return "", fmt.Errorf("%q is not a valid value for \"ssetype\"", value)
}

// init swaps the package-level openBucket function so that s3:// URLs
// go through silentS3Opener while every other scheme keeps using the
// default URL mux.
func init() {
	defaultOpenBucket := openBucket
	openBucket = func(ctx context.Context, bucketURL string) (*blob.Bucket, error) {
		u, err := url.Parse(bucketURL)
		if err == nil && strings.EqualFold(u.Scheme, s3blob.Scheme) {
			return silentS3Opener{}.OpenBucketURL(ctx, u)
		}
		return defaultOpenBucket(ctx, bucketURL)
	}
}
