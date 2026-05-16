package verify

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/timreynolds/vouch/internal/core"
)

func sriDigest(alg string, sum []byte) string {
	return alg + "-" + base64.StdEncoding.EncodeToString(sum)
}

func TestVerifyHash_SHA256_Matches(t *testing.T) {
	body := []byte("hello world")
	sum := sha256.Sum256(body)
	expected := HashExpectation{SHA256: hex.EncodeToString(sum[:])}

	result, digest := VerifyHash(body, expected)
	if result.Hash != core.VerificationOK {
		t.Fatalf("hash = %q, want ok (failure=%q)", result.Hash, result.FailureReason)
	}
	if digest != hex.EncodeToString(sum[:]) {
		t.Fatalf("digest = %q, want %q", digest, hex.EncodeToString(sum[:]))
	}
}

func TestVerifyHash_SHA256_Mismatch(t *testing.T) {
	body := []byte("hello world")
	expected := HashExpectation{SHA256: strings.Repeat("0", 64)}

	result, _ := VerifyHash(body, expected)
	if result.Hash != core.VerificationInvalid {
		t.Fatalf("hash = %q, want invalid", result.Hash)
	}
	if result.FailureReason != "sha256 digest mismatch" {
		t.Fatalf("FailureReason = %q", result.FailureReason)
	}
}

func TestVerifyHash_SHA1Shasum_Matches(t *testing.T) {
	body := []byte("hello world")
	sum := sha1.Sum(body)
	expected := HashExpectation{Shasum: hex.EncodeToString(sum[:])}

	result, _ := VerifyHash(body, expected)
	if result.Hash != core.VerificationOK {
		t.Fatalf("hash = %q, want ok", result.Hash)
	}
}

func TestVerifyHash_SHA1Shasum_Mismatch(t *testing.T) {
	body := []byte("hello world")
	expected := HashExpectation{Shasum: strings.Repeat("0", 40)}

	result, _ := VerifyHash(body, expected)
	if result.Hash != core.VerificationInvalid {
		t.Fatalf("hash = %q, want invalid", result.Hash)
	}
	if result.FailureReason != "sha1 shasum mismatch" {
		t.Fatalf("FailureReason = %q", result.FailureReason)
	}
}

func TestVerifyHash_SRI_SHA256_Matches(t *testing.T) {
	body := []byte("subresource integrity body")
	sum := sha256.Sum256(body)
	expected := HashExpectation{Integrity: sriDigest("sha256", sum[:])}

	result, _ := VerifyHash(body, expected)
	if result.Hash != core.VerificationOK {
		t.Fatalf("hash = %q, want ok (failure=%q)", result.Hash, result.FailureReason)
	}
}

func TestVerifyHash_SRI_SHA512_Matches(t *testing.T) {
	body := []byte("sha512 body")
	sum := sha512.Sum512(body)
	expected := HashExpectation{Integrity: sriDigest("sha512", sum[:])}

	result, _ := VerifyHash(body, expected)
	if result.Hash != core.VerificationOK {
		t.Fatalf("hash = %q, want ok", result.Hash)
	}
}

func TestVerifyHash_SRI_Mismatch(t *testing.T) {
	body := []byte("mismatch body")
	wrongDigest := sriDigest("sha256", bytes.Repeat([]byte{0}, sha256.Size))
	expected := HashExpectation{Integrity: wrongDigest}

	result, _ := VerifyHash(body, expected)
	if result.Hash != core.VerificationInvalid {
		t.Fatalf("hash = %q, want invalid", result.Hash)
	}
}

func TestVerifyHash_SRI_UnsupportedAlgorithmOnly(t *testing.T) {
	body := []byte("anything")
	// SHA1 / MD5 are not in vouch's SRI accept list. With ONLY an
	// unsupported algorithm listed, no supported digest is found.
	expected := HashExpectation{Integrity: sriDigest("md5", []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15})}

	result, _ := VerifyHash(body, expected)
	if result.Hash != core.VerificationInvalid {
		t.Fatalf("hash = %q, want invalid (only sha256/sha512 supported)", result.Hash)
	}
}

func TestVerifyHash_NoExpectation_MissingStatus(t *testing.T) {
	body := []byte("anything")
	result, digest := VerifyHash(body, HashExpectation{})
	if result.Hash != core.VerificationMissing {
		t.Fatalf("hash = %q, want missing", result.Hash)
	}
	// Subject digest is still computed and returned.
	sum := sha256.Sum256(body)
	if digest != hex.EncodeToString(sum[:]) {
		t.Fatalf("digest = %q, want %q", digest, hex.EncodeToString(sum[:]))
	}
}

func TestVerifyHash_Integrity_PreferredOverPlain(t *testing.T) {
	// When both Integrity and SHA256 are populated, Integrity takes
	// precedence. Set Integrity to a matching SRI and SHA256 to a value
	// that doesn't — assert the result is OK because integrity wins.
	body := []byte("hello world")
	sum := sha256.Sum256(body)
	expected := HashExpectation{
		Integrity: sriDigest("sha256", sum[:]),
		SHA256:    strings.Repeat("0", 64),
	}
	result, _ := VerifyHash(body, expected)
	if result.Hash != core.VerificationOK {
		t.Fatalf("hash = %q, want ok (Integrity should beat SHA256)", result.Hash)
	}
}

func TestSHA256Hex(t *testing.T) {
	body := []byte("hi")
	got := SHA256Hex(body)
	want := "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4"
	if got != want {
		t.Fatalf("SHA256Hex = %q, want %q", got, want)
	}
}
