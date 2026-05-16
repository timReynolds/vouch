package core

import (
	"net/http"
	"time"
)

type RequestKind string

const (
	RequestKindMetadata RequestKind = "metadata"
	RequestKindBlob     RequestKind = "blob"
	RequestKindOther    RequestKind = "other"
)

type PackageRequest struct {
	Ecosystem   string
	Name        string
	Version     string
	Kind        RequestKind
	Method      string
	Path        string
	OriginalURL string
	// Accept overrides the Accept header used when this request is sent
	// to the upstream registry. Empty means "*/*". Adapters set this on
	// internal metadata requests when they need a specific content
	// negotiation (e.g. PyPI's JSON simple index for PEP 658 lookups).
	Accept string
}

type Artifact struct {
	Request      PackageRequest
	StatusCode   int
	ContentType  string
	Body         []byte
	BodyFile     *BodyFile
	SizeBytes    int64
	SHA256       string
	NativeDigest string
	Headers      http.Header
	FetchedAt    time.Time
}

type CacheOutcome string

const (
	CacheOutcomeBypass  CacheOutcome = "bypass"
	CacheOutcomeMiss    CacheOutcome = "miss"
	CacheOutcomeHitCold CacheOutcome = "hit_cold"
)

type UpstreamResult struct {
	Artifact   *Artifact
	Duration   time.Duration
	CacheState CacheOutcome
}
