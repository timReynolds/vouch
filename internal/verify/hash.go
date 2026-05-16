package verify

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"strings"

	"github.com/timreynolds/vouch/internal/core"
	otelpkg "github.com/timreynolds/vouch/internal/otel"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
)

type HashExpectation struct {
	Integrity string
	Shasum    string
	SHA256    string
}

func VerifyNPMHash(body []byte, expected HashExpectation) (core.VerificationResult, string) {
	return VerifyHash(body, expected)
}

func VerifyHash(body []byte, expected HashExpectation) (core.VerificationResult, string) {
	return VerifyHashContext(context.Background(), body, expected)
}

// VerifyHashContext is a context-aware variant of VerifyHash that emits a tracing
// span around the hash check.
func VerifyHashContext(ctx context.Context, body []byte, expected HashExpectation) (core.VerificationResult, string) {
	return VerifyHashReaderContext(ctx, bytes.NewReader(body), expected)
}

func VerifyHashReaderContext(ctx context.Context, body io.Reader, expected HashExpectation) (core.VerificationResult, string) {
	_, span := otel.Tracer(otelpkg.TracerName).Start(ctx, "verify.hash")
	defer span.End()

	result := core.VerificationResult{
		Hash:       core.VerificationMissing,
		Provenance: core.VerificationNotRequired,
	}
	defer func() {
		span.SetAttributes(attribute.String("vouch.verify.hash.status", string(result.Hash)))
	}()

	sha1Hash := sha1.New()
	sha256Hash := sha256.New()
	sha512Hash := sha512.New()
	if _, err := io.Copy(io.MultiWriter(sha1Hash, sha256Hash, sha512Hash), body); err != nil {
		result.Hash = core.VerificationInvalid
		result.FailureReason = fmt.Sprintf("read artifact body: %v", err)
		return result, ""
	}
	sha1Hex := hex.EncodeToString(sha1Hash.Sum(nil))
	sha256Bytes := sha256Hash.Sum(nil)
	sha256Hex := hex.EncodeToString(sha256Bytes)
	sha512Bytes := sha512Hash.Sum(nil)
	result.SubjectDigest = sha256Hex

	if expected.Integrity != "" {
		if err := verifySubresourceIntegrityDigests(sha256Bytes, sha512Bytes, expected.Integrity); err != nil {
			result.Hash = core.VerificationInvalid
			result.FailureReason = err.Error()
			return result, sha256Hex
		}
		result.Hash = core.VerificationOK
		return result, sha256Hex
	}

	if expected.SHA256 != "" {
		if !strings.EqualFold(sha256Hex, expected.SHA256) {
			result.Hash = core.VerificationInvalid
			result.FailureReason = "sha256 digest mismatch"
			return result, sha256Hex
		}
		result.Hash = core.VerificationOK
		return result, sha256Hex
	}

	if expected.Shasum != "" {
		if !strings.EqualFold(sha1Hex, expected.Shasum) {
			result.Hash = core.VerificationInvalid
			result.FailureReason = "sha1 shasum mismatch"
			return result, sha256Hex
		}
		result.Hash = core.VerificationOK
		return result, sha256Hex
	}

	return result, sha256Hex
}

func SHA256Hex(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func verifySubresourceIntegrity(body []byte, integrity string) error {
	sum256 := sha256.Sum256(body)
	sum512 := sha512.Sum512(body)
	return verifySubresourceIntegrityDigests(sum256[:], sum512[:], integrity)
}

func verifySubresourceIntegrityDigests(sha256Digest, sha512Digest []byte, integrity string) error {
	for _, part := range strings.Fields(integrity) {
		algorithm, encoded, ok := strings.Cut(part, "-")
		if !ok {
			continue
		}
		expected, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return fmt.Errorf("decode integrity digest: %w", err)
		}
		var actual []byte
		switch strings.ToLower(algorithm) {
		case "sha512":
			actual = sha512Digest
		case "sha256":
			actual = sha256Digest
		default:
			continue
		}
		if string(actual) != string(expected) {
			return fmt.Errorf("%s integrity mismatch", algorithm)
		}
		return nil
	}
	return fmt.Errorf("no supported integrity digest found")
}
