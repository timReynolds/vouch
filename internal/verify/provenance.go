package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	sigbundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	sigtuf "github.com/sigstore/sigstore-go/pkg/tuf"
	sigverify "github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/timreynolds/vouch/internal/core"
	otelpkg "github.com/timreynolds/vouch/internal/otel"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
)

const (
	slsaProvenanceV02Predicate = "https://slsa.dev/provenance/v0.2"
	slsaProvenanceV1Predicate  = "https://slsa.dev/provenance/v1"
)

type ProvenanceVerifier interface {
	VerifyProvenance(ctx context.Context, artifact *core.Artifact) core.VerificationResult
}

type SigstoreNPMProvenanceVerifier struct {
	registryBase     *url.URL
	httpClient       *http.Client
	verifier         *sigverify.Verifier
	identityPolicies []sigverify.PolicyOption
}

type npmAttestationsResponse struct {
	Attestations []npmAttestation `json:"attestations"`
}

type npmAttestation struct {
	PredicateType string          `json:"predicateType"`
	Bundle        json.RawMessage `json:"bundle"`
}

func SupportsProvenance(ecosystem string) bool {
	switch ecosystem {
	case "npm", "pypi":
		return true
	default:
		return false
	}
}

func NewSigstoreProvenanceVerifier(ecosystem, registryBaseURL string, httpClient *http.Client) (ProvenanceVerifier, error) {
	switch ecosystem {
	case "npm":
		return NewSigstoreNPMProvenanceVerifier(registryBaseURL, httpClient)
	case "pypi":
		return NewSigstorePyPIProvenanceVerifier(registryBaseURL, httpClient)
	default:
		return nil, fmt.Errorf("unsupported provenance ecosystem %q", ecosystem)
	}
}

func NewSigstoreNPMProvenanceVerifier(registryBaseURL string, httpClient *http.Client) (*SigstoreNPMProvenanceVerifier, error) {
	registryBase, err := url.Parse(registryBaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse npm registry URL: %w", err)
	}
	if registryBase.Scheme == "" || registryBase.Host == "" {
		return nil, fmt.Errorf("npm registry URL %q must include scheme and host", registryBaseURL)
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
	identityPolicies, err := defaultNPMProvenanceIdentityPolicies()
	if err != nil {
		return nil, err
	}

	return &SigstoreNPMProvenanceVerifier{
		registryBase:     registryBase,
		httpClient:       httpClient,
		verifier:         verifier,
		identityPolicies: identityPolicies,
	}, nil
}

func (v *SigstoreNPMProvenanceVerifier) VerifyProvenance(ctx context.Context, artifact *core.Artifact) core.VerificationResult {
	return v.VerifyNPMProvenance(ctx, artifact)
}

func (v *SigstoreNPMProvenanceVerifier) VerifyNPMProvenance(ctx context.Context, artifact *core.Artifact) core.VerificationResult {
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
	if artifact.Request.Ecosystem != "npm" || artifact.Request.Name == "" || artifact.Request.Version == "" {
		return provenanceResult(core.VerificationUnsupported, "npm package name and version are required for provenance verification")
	}

	attestations, err := v.fetchNPMProvenanceAttestations(ctx, artifact.Request)
	if err != nil {
		return provenanceResult(core.VerificationInvalid, err.Error())
	}
	if len(attestations) == 0 {
		return provenanceResult(core.VerificationMissing, "npm registry did not provide provenance attestations")
	}

	expectedSubject := npmPackagePURL(artifact.Request.Name, artifact.Request.Version)
	var lastErr error
	for _, attestation := range attestations {
		if !isProvenancePredicate(attestation.PredicateType) {
			continue
		}
		if len(attestation.Bundle) == 0 {
			lastErr = fmt.Errorf("provenance attestation bundle is empty")
			continue
		}

		var bundle sigbundle.Bundle
		if err := json.Unmarshal(attestation.Bundle, &bundle); err != nil {
			lastErr = fmt.Errorf("decode sigstore provenance bundle: %w", err)
			continue
		}
		artifactBody, err := artifact.OpenBody()
		if err != nil {
			lastErr = fmt.Errorf("open artifact body: %w", err)
			continue
		}
		result, err := v.verifier.Verify(&bundle, sigverify.NewPolicy(
			sigverify.WithArtifact(artifactBody),
			v.identityPolicies...,
		))
		_ = artifactBody.Close()
		if err != nil {
			lastErr = fmt.Errorf("verify sigstore provenance bundle: %w", err)
			continue
		}
		if !statementHasSubject(result, expectedSubject) {
			lastErr = fmt.Errorf("provenance subject name mismatch: expected %s", expectedSubject)
			continue
		}

		verification := provenanceResult(core.VerificationOK, "")
		verification.SignerIdentity = signerIdentity(result)
		verification.SubjectDigest = statementSubjectDigest(result, expectedSubject)
		return verification
	}

	if lastErr != nil {
		return provenanceResult(core.VerificationInvalid, lastErr.Error())
	}
	return provenanceResult(core.VerificationMissing, "npm registry did not provide an SLSA provenance attestation")
}

func (v *SigstoreNPMProvenanceVerifier) fetchNPMProvenanceAttestations(ctx context.Context, req core.PackageRequest) ([]npmAttestation, error) {
	target, err := npmAttestationsURL(v.registryBase, req.Name, req.Version)
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Accept", "application/json")

	resp, err := v.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("fetch npm provenance attestations: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("fetch npm provenance attestations: status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read npm provenance attestations: %w", err)
	}
	var decoded npmAttestationsResponse
	if err := json.Unmarshal(body, &decoded); err != nil {
		return nil, fmt.Errorf("decode npm provenance attestations: %w", err)
	}
	return decoded.Attestations, nil
}

func sigstorePublicGoodTrustedRoot() (*root.TrustedRoot, error) {
	options := sigtuf.DefaultOptions()
	options.DisableLocalCache = true
	client, err := sigtuf.New(options)
	if err != nil {
		return nil, fmt.Errorf("initialize sigstore TUF client: %w", err)
	}
	trustedRootJSON, err := client.GetTarget("trusted_root.json")
	if err != nil {
		return nil, fmt.Errorf("fetch sigstore trusted root: %w", err)
	}
	trustedRoot, err := root.NewTrustedRootFromJSON(trustedRootJSON)
	if err != nil {
		return nil, fmt.Errorf("load sigstore trusted root: %w", err)
	}
	return trustedRoot, nil
}

func defaultNPMProvenanceIdentityPolicies() ([]sigverify.PolicyOption, error) {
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

func npmAttestationsURL(registryBase *url.URL, name, version string) (string, error) {
	if registryBase == nil {
		return "", fmt.Errorf("npm registry URL is required")
	}
	target := *registryBase
	escapedPath := strings.TrimRight(registryBase.EscapedPath(), "/") +
		"/-/npm/v1/attestations/" + escapeNPMPathSegment(name+"@"+version)
	decodedPath, err := url.PathUnescape(escapedPath)
	if err != nil {
		return "", fmt.Errorf("decode npm attestations path: %w", err)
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

func npmPackagePURL(name, version string) string {
	escapedName := escapeNPMPathSegment(name)
	escapedName = strings.ReplaceAll(escapedName, "%2F", "/")
	escapedName = strings.ReplaceAll(escapedName, "%2f", "/")
	return "pkg:npm/" + escapedName + "@" + escapeNPMPathSegment(version)
}

func escapeNPMPathSegment(value string) string {
	return strings.ReplaceAll(url.PathEscape(value), "@", "%40")
}

func isProvenancePredicate(predicateType string) bool {
	return predicateType == slsaProvenanceV1Predicate || predicateType == slsaProvenanceV02Predicate
}

func statementHasSubject(result *sigverify.VerificationResult, expectedSubject string) bool {
	if result == nil || result.Statement == nil {
		return false
	}
	for _, subject := range result.Statement.Subject {
		if subject.Name == expectedSubject {
			return true
		}
	}
	return false
}

func statementSubjectDigest(result *sigverify.VerificationResult, expectedSubject string) string {
	if result == nil || result.Statement == nil {
		return ""
	}
	for _, subject := range result.Statement.Subject {
		if subject.Name != expectedSubject || len(subject.Digest) == 0 {
			continue
		}
		algorithms := make([]string, 0, len(subject.Digest))
		for algorithm := range subject.Digest {
			algorithms = append(algorithms, algorithm)
		}
		sort.Strings(algorithms)
		algorithm := algorithms[0]
		return algorithm + ":" + subject.Digest[algorithm]
	}
	return ""
}

func signerIdentity(result *sigverify.VerificationResult) string {
	if result == nil || result.Signature == nil || result.Signature.Certificate == nil {
		return ""
	}
	return result.Signature.Certificate.SubjectAlternativeName
}

func provenanceResult(status core.VerificationStatus, reason string) core.VerificationResult {
	return core.VerificationResult{
		Hash:          core.VerificationNotRequired,
		Provenance:    status,
		FailureReason: reason,
	}
}
