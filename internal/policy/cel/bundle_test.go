package cel

import (
	"strings"
	"testing"
)

func TestParseBundle_EmptyFails(t *testing.T) {
	if _, err := ParseBundle(nil); err == nil {
		t.Fatal("expected error for empty bundle")
	}
}

func TestParseBundle_NoRulesFails(t *testing.T) {
	_, err := ParseBundle([]byte("pre_fetch: []\npost_fetch: []\n"))
	if err == nil {
		t.Fatal("expected error when bundle has no rules")
	}
	if !strings.Contains(err.Error(), "no rules") {
		t.Errorf("error %q should mention 'no rules'", err)
	}
}

func TestParseBundle_MalformedYAMLFails(t *testing.T) {
	if _, err := ParseBundle([]byte("pre_fetch: : :\n")); err == nil {
		t.Fatal("expected error for malformed YAML")
	}
}

func TestNew_BadCELCompileErrors(t *testing.T) {
	b := &Bundle{
		PreFetch: []Rule{
			{ID: "bad", When: "no_such_var > 0", Decision: "allow", Reason: "\"x\""},
		},
	}
	_, err := New(b)
	if err == nil {
		t.Fatal("expected compile error for unknown variable")
	}
	if !strings.Contains(err.Error(), "bad") {
		t.Errorf("error should mention the offending rule id, got %q", err)
	}
}

func TestNew_UnknownDecisionFails(t *testing.T) {
	b := &Bundle{
		PreFetch: []Rule{
			{ID: "weird", When: "true", Decision: "maybe", Reason: "\"x\""},
		},
	}
	_, err := New(b)
	if err == nil {
		t.Fatal("expected error for unknown decision")
	}
}

func TestNew_BadReasonTypeFails(t *testing.T) {
	b := &Bundle{
		PreFetch: []Rule{
			{ID: "bad_reason", When: "true", Decision: "allow", Reason: "42"},
		},
	}
	_, err := New(b)
	if err == nil {
		t.Fatal("expected type error when reason returns int")
	}
}

func TestNew_UnknownRequiredCapabilityFails(t *testing.T) {
	b := &Bundle{
		PreFetch: []Rule{
			{
				ID:       "unsupported_required",
				When:     "true",
				Decision: "allow",
				Reason:   "\"x\"",
				Required: map[string]string{"signature": "true"},
			},
		},
	}
	_, err := New(b)
	if err == nil {
		t.Fatal("expected error for unknown required capability")
	}
	if !strings.Contains(err.Error(), "signature") {
		t.Errorf("error should mention signature, got %q", err)
	}
}
