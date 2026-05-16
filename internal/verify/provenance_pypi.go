package verify

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	protorekor "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	sigbundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	sigverify "github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/timreynolds/vouch/internal/core"
	otelpkg "github.com/timreynolds/vouch/internal/otel"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
)

const (
	pypiIntegrityAccept    = "application/vnd.pypi.integrity.v1+json"
	pypiPublishPredicate   = "https://docs.pypi.org/attestations/publish/v1"
	sigstoreBundleV03Media = "application/vnd.dev.sigstore.bundle.v0.3+json"
	dsseInTotoPayloadType  = "application/vnd.in-toto+json"
)

var pypiNormalizePattern = regexp.MustCompile(`[-_.]+`)

type SigstorePyPIProvenanceVerifier struct {
	registryBase     *url.URL
	httpClient       *http.Client
	verifier         *sigverify.Verifier
	identityPolicies []sigverify.PolicyOption
}

type pypiProvenance struct {
	Version            int                     `json:"version"`
	AttestationBundles []pypiAttestationBundle `json:"attestation_bundles"`
}

type pypiAttestationBundle struct {
	Attestations []pypiAttestation `json:"attestations"`
}

type pypiAttestation struct {
	Version              int                      `json:"version"`
	Envelope             pypiEnvelope             `json:"envelope"`
	VerificationMaterial pypiVerificationMaterial `json:"verification_material"`
}

type pypiEnvelope struct {
	Statement string `json:"statement"`
	Signature string `json:"signature"`
}

type pypiVerificationMaterial struct {
	Certificate         string                     `json:"certificate"`
	TransparencyEntries []pypiTransparencyLogEntry `json:"transparency_entries"`
}

type pypiTransparencyLogEntry struct {
	CanonicalizedBody string                `json:"canonicalizedBody"`
	InclusionPromise  *pypiInclusionPromise `json:"inclusionPromise"`
	InclusionProof    *pypiInclusionProof   `json:"inclusionProof"`
	IntegratedTime    jsonInt64             `json:"integratedTime"`
	KindVersion       *pypiKindVersion      `json:"kindVersion"`
	LogID             *pypiLogID            `json:"logId"`
	LogIndex          jsonInt64             `json:"logIndex"`
}

type pypiInclusionPromise struct {
	SignedEntryTimestamp string `json:"signedEntryTimestamp"`
}

type pypiInclusionProof struct {
	Checkpoint *pypiCheckpoint `json:"checkpoint"`
	Hashes     []string        `json:"hashes"`
	LogIndex   jsonInt64       `json:"logIndex"`
	RootHash   string          `json:"rootHash"`
	TreeSize   jsonInt64       `json:"treeSize"`
}

type pypiCheckpoint struct {
	Envelope string `json:"envelope"`
}

type pypiKindVersion struct {
	Kind    string `json:"kind"`
	Version string `json:"version"`
}

type pypiLogID struct {
	KeyID string `json:"keyId"`
}

type jsonInt64 int64

func NewSigstorePyPIProvenanceVerifier(registryBaseURL string, httpClient *http.Client) (*SigstorePyPIProvenanceVerifier, error) {
	registryBase, err := url.Parse(registryBaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse PyPI registry URL: %w", err)
	}
	if registryBase.Scheme == "" || registryBase.Host == "" {
		return nil, fmt.Errorf("PyPI registry URL %q must include scheme and host", registryBaseURL)
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}

	trustedRoot, err := sigstorePublicGoodTrustedRoot()
	if err != nil {
		return nil, err
	}
	verifier, err := sigverify.NewVerifier(
		root.TrustedMaterialCollection{trustedRoot},
		sigverify.WithTransparencyLog(1),
		sigverify.WithObserverTimestamps(1),
		sigverify.WithSignedCertificateTimestamps(1),
	)
	if err != nil {
		return nil, fmt.Errorf("create sigstore verifier: %w", err)
	}
	identityPolicies, err := defaultPyPIProvenanceIdentityPolicies()
	if err != nil {
		return nil, err
	}

	return &SigstorePyPIProvenanceVerifier{
		registryBase:     registryBase,
		httpClient:       httpClient,
		verifier:         verifier,
		identityPolicies: identityPolicies,
	}, nil
}

func (v *SigstorePyPIProvenanceVerifier) VerifyProvenance(ctx context.Context, artifact *core.Artifact) core.VerificationResult {
	ctx, span := otel.Tracer(otelpkg.TracerName).Start(ctx, "verify.provenance")
	defer span.End()

	if artifact == nil {
		return provenanceResult(core.VerificationMissing, "cannot verify provenance for nil artifact")
	}
	span.SetAttributes(
		attribute.String("vouch.ecosystem", artifact.Request.Ecosystem),
		attribute.String("vouch.package", artifact.Request.Name),
		attribute.String("vouch.version", artifact.Request.Version),
	)
	if artifact.Request.Ecosystem != "pypi" || artifact.Request.Name == "" || artifact.Request.Version == "" {
		return provenanceResult(core.VerificationUnsupported, "PyPI package name and version are required for provenance verification")
	}
	filename := pypiDistributionFilename(artifact.Request)
	if filename == "" {
		return provenanceResult(core.VerificationUnsupported, "PyPI distribution filename is required for provenance verification")
	}

	provenance, err := v.fetchPyPIProvenance(ctx, artifact.Request, filename)
	if err != nil {
		return provenanceResult(core.VerificationInvalid, err.Error())
	}
	if provenance == nil || len(provenance.AttestationBundles) == 0 {
		return provenanceResult(core.VerificationMissing, "PyPI did not provide provenance attestations")
	}
	if provenance.Version != 1 {
		return provenanceResult(core.VerificationInvalid, fmt.Sprintf("unsupported PyPI provenance version %d", provenance.Version))
	}

	var lastErr error
	for _, attestationBundle := range provenance.AttestationBundles {
		for _, attestation := range attestationBundle.Attestations {
			bundle, err := pypiAttestationToSigstoreBundle(attestation)
			if err != nil {
				lastErr = err
				continue
			}
			artifactBody, err := artifact.OpenBody()
			if err != nil {
				lastErr = fmt.Errorf("open artifact body: %w", err)
				continue
			}
			result, err := v.verifier.Verify(bundle, sigverify.NewPolicy(
				sigverify.WithArtifact(artifactBody),
				v.identityPolicies...,
			))
			_ = artifactBody.Close()
			if err != nil {
				lastErr = fmt.Errorf("verify PyPI provenance bundle: %w", err)
				continue
			}
			if result.Statement == nil {
				lastErr = fmt.Errorf("PyPI provenance bundle did not contain an in-toto statement")
				continue
			}
			if !isPyPIAttestationPredicate(result.Statement.PredicateType) {
				lastErr = fmt.Errorf("unsupported PyPI attestation predicate: %s", result.Statement.PredicateType)
				continue
			}
			if !statementHasSingleSubject(result, filename) {
				lastErr = fmt.Errorf("PyPI provenance subject name mismatch: expected %s", filename)
				continue
			}

			verification := provenanceResult(core.VerificationOK, "")
			verification.SignerIdentity = signerIdentity(result)
			verification.SubjectDigest = statementSubjectDigest(result, filename)
			return verification
		}
	}

	if lastErr != nil {
		return provenanceResult(core.VerificationInvalid, lastErr.Error())
	}
	return provenanceResult(core.VerificationMissing, "PyPI did not provide a supported provenance attestation")
}

func (v *SigstorePyPIProvenanceVerifier) fetchPyPIProvenance(ctx context.Context, req core.PackageRequest, filename string) (*pypiProvenance, error) {
	target, err := pypiProvenanceURL(v.registryBase, req.Name, req.Version, filename)
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Accept", pypiIntegrityAccept)

	resp, err := v.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("fetch PyPI provenance: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("fetch PyPI provenance: status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read PyPI provenance: %w", err)
	}
	var decoded pypiProvenance
	if err := json.Unmarshal(body, &decoded); err != nil {
		return nil, fmt.Errorf("decode PyPI provenance: %w", err)
	}
	return &decoded, nil
}

func pypiAttestationToSigstoreBundle(attestation pypiAttestation) (*sigbundle.Bundle, error) {
	if attestation.Version != 1 {
		return nil, fmt.Errorf("unsupported PyPI attestation version %d", attestation.Version)
	}

	statement, err := decodeBase64Field(attestation.Envelope.Statement, "envelope.statement")
	if err != nil {
		return nil, err
	}
	signature, err := decodeBase64Field(attestation.Envelope.Signature, "envelope.signature")
	if err != nil {
		return nil, err
	}
	certificate, err := decodeBase64Field(attestation.VerificationMaterial.Certificate, "verification_material.certificate")
	if err != nil {
		return nil, err
	}
	if len(attestation.VerificationMaterial.TransparencyEntries) == 0 {
		return nil, fmt.Errorf("PyPI attestation did not include transparency entries")
	}
	tlogEntries := make([]*protorekor.TransparencyLogEntry, 0, len(attestation.VerificationMaterial.TransparencyEntries))
	for i, entry := range attestation.VerificationMaterial.TransparencyEntries {
		converted, err := entry.toProto()
		if err != nil {
			return nil, fmt.Errorf("transparency entry %d: %w", i, err)
		}
		tlogEntries = append(tlogEntries, converted)
	}

	return sigbundle.NewBundle(&protobundle.Bundle{
		MediaType: sigstoreBundleV03Media,
		VerificationMaterial: &protobundle.VerificationMaterial{
			Content: &protobundle.VerificationMaterial_Certificate{
				Certificate: &protocommon.X509Certificate{RawBytes: certificate},
			},
			TlogEntries: tlogEntries,
		},
		Content: &protobundle.Bundle_DsseEnvelope{
			DsseEnvelope: &protodsse.Envelope{
				Payload:     statement,
				PayloadType: dsseInTotoPayloadType,
				Signatures: []*protodsse.Signature{
					{Sig: signature},
				},
			},
		},
	})
}

func (e pypiTransparencyLogEntry) toProto() (*protorekor.TransparencyLogEntry, error) {
	if e.LogID == nil {
		return nil, fmt.Errorf("missing logId")
	}
	keyID, err := decodeBase64Field(e.LogID.KeyID, "logId.keyId")
	if err != nil {
		return nil, err
	}
	if e.KindVersion == nil {
		return nil, fmt.Errorf("missing kindVersion")
	}
	canonicalizedBody, err := decodeBase64Field(e.CanonicalizedBody, "canonicalizedBody")
	if err != nil {
		return nil, err
	}

	var inclusionPromise *protorekor.InclusionPromise
	if e.InclusionPromise != nil {
		set, err := decodeBase64Field(e.InclusionPromise.SignedEntryTimestamp, "inclusionPromise.signedEntryTimestamp")
		if err != nil {
			return nil, err
		}
		inclusionPromise = &protorekor.InclusionPromise{SignedEntryTimestamp: set}
	}
	inclusionProof, err := e.InclusionProof.toProto()
	if err != nil {
		return nil, err
	}

	return &protorekor.TransparencyLogEntry{
		LogIndex: e.LogIndex.Int64(),
		LogId: &protocommon.LogId{
			KeyId: keyID,
		},
		KindVersion: &protorekor.KindVersion{
			Kind:    e.KindVersion.Kind,
			Version: e.KindVersion.Version,
		},
		IntegratedTime:    e.IntegratedTime.Int64(),
		InclusionPromise:  inclusionPromise,
		InclusionProof:    inclusionProof,
		CanonicalizedBody: canonicalizedBody,
	}, nil
}

func (p *pypiInclusionProof) toProto() (*protorekor.InclusionProof, error) {
	if p == nil {
		return nil, fmt.Errorf("missing inclusionProof")
	}
	rootHash, err := decodeBase64Field(p.RootHash, "inclusionProof.rootHash")
	if err != nil {
		return nil, err
	}
	hashes := make([][]byte, 0, len(p.Hashes))
	for i, rawHash := range p.Hashes {
		hash, err := decodeBase64Field(rawHash, fmt.Sprintf("inclusionProof.hashes[%d]", i))
		if err != nil {
			return nil, err
		}
		hashes = append(hashes, hash)
	}
	var checkpoint *protorekor.Checkpoint
	if p.Checkpoint != nil {
		checkpoint = &protorekor.Checkpoint{Envelope: p.Checkpoint.Envelope}
	}
	return &protorekor.InclusionProof{
		LogIndex:   p.LogIndex.Int64(),
		RootHash:   rootHash,
		TreeSize:   p.TreeSize.Int64(),
		Hashes:     hashes,
		Checkpoint: checkpoint,
	}, nil
}

func defaultPyPIProvenanceIdentityPolicies() ([]sigverify.PolicyOption, error) {
	identitySpecs := []struct {
		issuer   string
		sanRegex string
	}{
		{
			issuer:   "https://token.actions.githubusercontent.com",
			sanRegex: `^https://github\.com/.+`,
		},
		{
			issuer:   "https://gitlab.com",
			sanRegex: `^https://gitlab\.com/.+`,
		},
		{
			issuer:   "https://accounts.google.com",
			sanRegex: `^[^@]+@[^@]+\.iam\.gserviceaccount\.com$`,
		},
	}

	policies := make([]sigverify.PolicyOption, 0, len(identitySpecs))
	for _, spec := range identitySpecs {
		identity, err := sigverify.NewShortCertificateIdentity(spec.issuer, "", "", spec.sanRegex)
		if err != nil {
			return nil, fmt.Errorf("create provenance identity policy: %w", err)
		}
		policies = append(policies, sigverify.WithCertificateIdentity(identity))
	}
	return policies, nil
}

func pypiProvenanceURL(registryBase *url.URL, project, version, filename string) (string, error) {
	if registryBase == nil {
		return "", fmt.Errorf("PyPI registry URL is required")
	}
	if project == "" || version == "" || filename == "" {
		return "", fmt.Errorf("PyPI project, version, and filename are required")
	}
	target := *registryBase
	escapedPath := strings.TrimRight(registryBase.EscapedPath(), "/") +
		"/integrity/" + url.PathEscape(normalizePyPIProjectName(project)) +
		"/" + url.PathEscape(version) +
		"/" + url.PathEscape(filename) +
		"/provenance"
	decodedPath, err := url.PathUnescape(escapedPath)
	if err != nil {
		return "", fmt.Errorf("decode PyPI provenance path: %w", err)
	}
	target.Path = decodedPath
	if decodedPath != escapedPath {
		target.RawPath = escapedPath
	} else {
		target.RawPath = ""
	}
	target.RawQuery = ""
	return target.String(), nil
}

func normalizePyPIProjectName(name string) string {
	return pypiNormalizePattern.ReplaceAllString(strings.ToLower(name), "-")
}

func pypiDistributionFilename(req core.PackageRequest) string {
	filename := path.Base(req.Path)
	if filename == "." || filename == "/" {
		return ""
	}
	decoded, err := url.PathUnescape(filename)
	if err != nil {
		return filename
	}
	return decoded
}

func isPyPIAttestationPredicate(predicateType string) bool {
	return predicateType == slsaProvenanceV1Predicate || predicateType == pypiPublishPredicate
}

func statementHasSingleSubject(result *sigverify.VerificationResult, expectedSubject string) bool {
	if result == nil || result.Statement == nil || len(result.Statement.Subject) != 1 {
		return false
	}
	return result.Statement.Subject[0].Name == expectedSubject
}

func decodeBase64Field(value, field string) ([]byte, error) {
	if value == "" {
		return nil, fmt.Errorf("%s is required", field)
	}
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err == nil {
		return decoded, nil
	}
	decoded, rawErr := base64.RawStdEncoding.DecodeString(value)
	if rawErr == nil {
		return decoded, nil
	}
	return nil, fmt.Errorf("decode %s: %w", field, err)
}

func (n *jsonInt64) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err == nil {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return err
		}
		*n = jsonInt64(parsed)
		return nil
	}
	var parsed int64
	if err := json.Unmarshal(data, &parsed); err != nil {
		return err
	}
	*n = jsonInt64(parsed)
	return nil
}

func (n jsonInt64) Int64() int64 {
	return int64(n)
}
