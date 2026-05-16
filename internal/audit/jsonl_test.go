package audit

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/timreynolds/vouch/internal/core"
)

func TestJSONLRecorder(t *testing.T) {
	path := t.TempDir() + "/audit/log.jsonl"
	recorder, err := NewJSONLRecorder(path)
	if err != nil {
		t.Fatal(err)
	}
	defer recorder.Close()

	err = recorder.Record(context.Background(), Entry{
		ID:             "test-id",
		ServedAt:       time.Unix(0, 0).UTC(),
		ClientIdentity: "anonymous",
		Ecosystem:      "npm",
		Package:        "left-pad",
		Version:        "1.0.0",
		RequestKind:    core.RequestKindBlob,
		PolicyDecision: core.PolicyAllow,
		PolicyReason:   "test",
		Verification:   core.VerificationResult{Hash: core.VerificationOK},
		CacheOutcome:   core.CacheOutcomeBypass,
	})
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"package":"left-pad"`) {
		t.Fatalf("jsonl entry missing package: %s", data)
	}
}

// TestJSONLRecorder_PersistsStatusCode locks in that StatusCode set on the
// Entry struct is serialised in the JSONL line — Postgres has its own
// column for it but JSONL relies on the json tag.
func TestJSONLRecorder_PersistsStatusCode(t *testing.T) {
	path := t.TempDir() + "/audit/log.jsonl"
	recorder, err := NewJSONLRecorder(path)
	if err != nil {
		t.Fatal(err)
	}
	defer recorder.Close()

	err = recorder.Record(context.Background(), Entry{
		ID:             "test-status",
		ServedAt:       time.Unix(0, 0).UTC(),
		ClientIdentity: "anonymous",
		Ecosystem:      "npm",
		Package:        "is-number",
		Version:        "7.0.0",
		RequestKind:    core.RequestKindBlob,
		PolicyDecision: core.PolicyAllow,
		PolicyReason:   "ok",
		Verification:   core.VerificationResult{Hash: core.VerificationOK},
		CacheOutcome:   core.CacheOutcomeHitCold,
		StatusCode:     206,
	})
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"status_code":206`) {
		t.Fatalf("jsonl entry missing status_code=206: %s", data)
	}
}

// TestJSONLRecorder_PersistsMethod locks in that Method set on the Entry
// struct is serialised in the JSONL line. Without this, HEAD probes and
// GET downloads produce indistinguishable lines.
func TestJSONLRecorder_PersistsMethod(t *testing.T) {
	path := t.TempDir() + "/audit/log.jsonl"
	recorder, err := NewJSONLRecorder(path)
	if err != nil {
		t.Fatal(err)
	}
	defer recorder.Close()

	err = recorder.Record(context.Background(), Entry{
		ID:             "test-method",
		ServedAt:       time.Unix(0, 0).UTC(),
		ClientIdentity: "anonymous",
		Method:         "HEAD",
		Ecosystem:      "npm",
		Package:        "is-number",
		Version:        "7.0.0",
		RequestKind:    core.RequestKindBlob,
		PolicyDecision: core.PolicyAllow,
		PolicyReason:   "ok",
		Verification:   core.VerificationResult{Hash: core.VerificationOK},
		CacheOutcome:   core.CacheOutcomeHitCold,
		StatusCode:     200,
	})
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"method":"HEAD"`) {
		t.Fatalf("jsonl entry missing method=HEAD: %s", data)
	}
}
