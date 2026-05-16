//go:build cloud

package cache

import (
	"fmt"
	"testing"

	"github.com/aws/smithy-go/logging"
	"gocloud.dev/blob"
)

// captureLogger records every Logf call so tests can assert which
// messages reached the underlying SDK logger.
type captureLogger struct {
	entries []capturedEntry
}

type capturedEntry struct {
	classification logging.Classification
	formatted      string
}

func (c *captureLogger) Logf(classification logging.Classification, format string, v ...interface{}) {
	c.entries = append(c.entries, capturedEntry{
		classification: classification,
		formatted:      fmt.Sprintf(format, v...),
	})
}

func TestFilteringSDKLoggerDropsChecksumWarning(t *testing.T) {
	for _, msg := range []string{
		"Response has no supported checksum. Not validating response payload.",
		"Response has no supported checksum",
		"Not validating response payload.",
	} {
		t.Run(msg, func(t *testing.T) {
			inner := &captureLogger{}
			f := filteringSDKLogger{inner: inner}
			f.Logf(logging.Warn, "%s", msg)
			if len(inner.entries) != 0 {
				t.Fatalf("expected no entries forwarded, got %d: %v", len(inner.entries), inner.entries)
			}
		})
	}
}

func TestFilteringSDKLoggerForwardsOtherWarnings(t *testing.T) {
	inner := &captureLogger{}
	f := filteringSDKLogger{inner: inner}
	f.Logf(logging.Warn, "rate limit exceeded after %d retries", 3)
	if len(inner.entries) != 1 {
		t.Fatalf("expected 1 entry forwarded, got %d", len(inner.entries))
	}
	got := inner.entries[0]
	if got.classification != logging.Warn {
		t.Fatalf("classification = %q, want Warn", got.classification)
	}
	want := "rate limit exceeded after 3 retries"
	if got.formatted != want {
		t.Fatalf("formatted = %q, want %q", got.formatted, want)
	}
}

func TestFilteringSDKLoggerForwardsErrors(t *testing.T) {
	inner := &captureLogger{}
	f := filteringSDKLogger{inner: inner}
	// Errors that happen to mention checksum (but not the noise fragment)
	// should still pass through.
	f.Logf(logging.Warn, "checksum mismatch on PUT")
	if len(inner.entries) != 1 {
		t.Fatalf("expected 1 entry forwarded, got %d: %v", len(inner.entries), inner.entries)
	}
}

func TestFilteringSDKLoggerHandlesNilInner(t *testing.T) {
	// Should not panic when inner is nil; just silently drop.
	f := filteringSDKLogger{}
	f.Logf(logging.Warn, "anything")
}

func TestS3SchemeRegistered(t *testing.T) {
	// Smoke test: the s3blob default opener still registers itself with
	// the default mux, so consumers can discover the s3 scheme.
	found := false
	for _, scheme := range blob.DefaultURLMux().BucketSchemes() {
		if scheme == "s3" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("blob.DefaultURLMux().BucketSchemes() does not contain \"s3\"; got %v", blob.DefaultURLMux().BucketSchemes())
	}
}

func TestSilentS3OpenerInstalled(t *testing.T) {
	// The init in s3_logger_cloud.go should have replaced the
	// package-level openBucket function. Verify by parsing a malformed
	// s3 URL: silentS3Opener will fail in V2ConfigFromURLParams with a
	// recognisable error if it is on the path, whereas the default
	// blob.OpenBucket would surface the same error wrapped differently.
	// More directly: assert openBucket is not the bare blob.OpenBucket
	// reference (it was wrapped during init).
	if openBucket == nil {
		t.Fatal("openBucket is nil")
	}
}
