package core

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync/atomic"
)

// BodyFile points at an immutable response body on disk. It is reference
// counted so singleflight callers can safely clone artifacts while the last
// response cleanup removes the temporary file.
type BodyFile struct {
	path    string
	cleanup bool
	refs    atomic.Int64
}

func NewBodyFile(path string, cleanup bool) *BodyFile {
	body := &BodyFile{path: path, cleanup: cleanup}
	body.refs.Store(1)
	return body
}

func (b *BodyFile) Path() string {
	if b == nil {
		return ""
	}
	return b.path
}

func (b *BodyFile) Retain() *BodyFile {
	if b == nil {
		return nil
	}
	b.refs.Add(1)
	return b
}

func (b *BodyFile) Release() error {
	if b == nil {
		return nil
	}
	refs := b.refs.Add(-1)
	if refs > 0 || !b.cleanup {
		return nil
	}
	if refs < 0 {
		return fmt.Errorf("artifact body file %q released too many times", b.path)
	}
	return os.Remove(b.path)
}

func (a *Artifact) Clone() *Artifact {
	if a == nil {
		return nil
	}
	clone := *a
	if a.Body != nil {
		clone.Body = append([]byte(nil), a.Body...)
	}
	clone.BodyFile = a.BodyFile.Retain()
	clone.Headers = cloneHeader(a.Headers)
	return &clone
}

// CloneShareBody returns a shallow copy of the artifact whose Body shares
// the same underlying byte slice as the original. The Headers map is
// cloned so callers can mutate (Add/Del/Set) headers independently, and
// the BodyFile reference is retained as in Clone(). The rest of the
// struct is copied by value.
//
// Safe ONLY when callers treat artifact.Body as read-only — they may
// read it freely or REPLACE the field outright (e.g. artifact.Body =
// rewritten), but MUST NOT mutate the bytes through the slice (no
// indexing assignment, no append into the same backing array, no
// passing it to APIs that write through the slice).
//
// This exists for the dedup-waiter path, where N concurrent callers
// observe the same upstream result. Deep-copying the body (as Clone
// does) costs O(N * body) memory, which has OOM'd the proxy on large
// packuments with high concurrency. All current downstream consumers
// (filterMetadata, RewriteMetadata in npm/pypi/crates, hash verify via
// OpenBody, http.ServeContent, blob cache PutMetadata) only read Body
// or replace the field, never mutate the underlying bytes.
func (a *Artifact) CloneShareBody() *Artifact {
	if a == nil {
		return nil
	}
	clone := *a
	// Body intentionally shared — see doc comment.
	clone.BodyFile = a.BodyFile.Retain()
	clone.Headers = cloneHeader(a.Headers)
	return &clone
}

func (a *Artifact) Close() error {
	if a == nil || a.BodyFile == nil {
		return nil
	}
	bodyFile := a.BodyFile
	a.BodyFile = nil
	return bodyFile.Release()
}

func (a *Artifact) OpenBody() (io.ReadCloser, error) {
	if a == nil {
		return nil, fmt.Errorf("nil artifact")
	}
	if a.BodyFile != nil {
		return os.Open(a.BodyFile.Path())
	}
	return io.NopCloser(bytes.NewReader(a.Body)), nil
}

func (a *Artifact) BodyBytes() ([]byte, error) {
	if a == nil {
		return nil, fmt.Errorf("nil artifact")
	}
	if a.BodyFile != nil {
		return os.ReadFile(a.BodyFile.Path())
	}
	return append([]byte(nil), a.Body...), nil
}

func (a *Artifact) BodySize() int64 {
	if a == nil {
		return 0
	}
	if a.BodyFile != nil {
		return a.SizeBytes
	}
	return int64(len(a.Body))
}

func (a *Artifact) WriteBodyTo(w io.Writer) (int64, error) {
	r, err := a.OpenBody()
	if err != nil {
		return 0, err
	}
	defer r.Close()
	return io.Copy(w, r)
}

func (r *UpstreamResult) Clone() *UpstreamResult {
	if r == nil {
		return nil
	}
	clone := *r
	clone.Artifact = r.Artifact.Clone()
	return &clone
}

// CloneShareBody mirrors Artifact.CloneShareBody at the UpstreamResult
// level: the wrapped artifact's Body slice is shared with the original.
// See Artifact.CloneShareBody for the safety contract.
func (r *UpstreamResult) CloneShareBody() *UpstreamResult {
	if r == nil {
		return nil
	}
	clone := *r
	clone.Artifact = r.Artifact.CloneShareBody()
	return &clone
}

func (r *UpstreamResult) Close() error {
	if r == nil || r.Artifact == nil {
		return nil
	}
	return r.Artifact.Close()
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
