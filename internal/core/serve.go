package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"time"
)

// ServeArtifactBody writes the artifact body to w using http.ServeContent,
// which honours If-None-Match, If-Modified-Since, Range, and HEAD.
//
// Callers must set Content-Type and any per-ecosystem headers on w BEFORE
// invoking. The artifact's ETag (SHA256 if present) and Last-Modified
// (preferring upstream's value, falling back to FetchedAt) are set here;
// if the caller already populated them they are preserved (ServeContent
// reads them back).
//
// Note: scope is blob (RequestKindBlob) responses. Metadata responses can
// also benefit but the win is smaller; this helper still works correctly
// for them, just without an ETag when the artifact lacks SHA256.
func ServeArtifactBody(w http.ResponseWriter, r *http.Request, artifact *Artifact) error {
	// ETag: use the artifact SHA256 if we have it, quoted per RFC 7232.
	// If the artifact lacks a precomputed hash (typical for rewritten
	// metadata responses), derive one from the body so conditional GETs
	// via If-None-Match still work. Hashing an in-memory body costs
	// ~7ms for a 15 MB packument on commodity hardware — acceptable for
	// the bandwidth saving on cache-cold revisits.
	if w.Header().Get("ETag") == "" {
		etag := artifact.SHA256
		if etag == "" && artifact.BodyFile == nil && len(artifact.Body) > 0 {
			sum := sha256.Sum256(artifact.Body)
			etag = hex.EncodeToString(sum[:])
		}
		if etag != "" {
			w.Header().Set("ETag", `"`+etag+`"`)
		}
	}
	// Prefer the upstream's true Last-Modified over the time vouch happened
	// to fetch the bytes. Clients keying their cache on Last-Modified
	// otherwise see a fresh-looking timestamp every time vouch revalidates,
	// and `If-Modified-Since: <upstream's true mtime>` would never match
	// because the artifact's actual mtime never appears in our responses.
	modtime := upstreamLastModified(artifact)
	if modtime.IsZero() {
		modtime = artifact.FetchedAt
	}
	if modtime.IsZero() {
		modtime = time.Now().UTC()
	}

	if artifact.BodyFile != nil {
		f, err := os.Open(artifact.BodyFile.Path())
		if err != nil {
			return err
		}
		defer f.Close()
		http.ServeContent(w, r, "", modtime, f)
		return nil
	}

	http.ServeContent(w, r, "", modtime, bytes.NewReader(artifact.Body))
	return nil
}

// upstreamLastModified parses the Last-Modified header value the upstream
// returned for this artifact. Returns the zero time when the header is
// absent or unparseable, in which case callers should fall back to
// FetchedAt.
func upstreamLastModified(artifact *Artifact) time.Time {
	if artifact == nil || artifact.Headers == nil {
		return time.Time{}
	}
	raw := artifact.Headers.Get("Last-Modified")
	if raw == "" {
		return time.Time{}
	}
	if t, err := http.ParseTime(raw); err == nil {
		return t
	}
	return time.Time{}
}
