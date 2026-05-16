package verify

import (
	"net/url"
	"testing"
)

func TestNPMAttestationsURL(t *testing.T) {
	base, err := url.Parse("https://registry.npmjs.org/")
	if err != nil {
		t.Fatal(err)
	}

	got, err := npmAttestationsURL(base, "@npmcli/package-json", "6.2.0")
	if err != nil {
		t.Fatal(err)
	}
	want := "https://registry.npmjs.org/-/npm/v1/attestations/%40npmcli%2Fpackage-json%406.2.0"
	if got != want {
		t.Fatalf("attestations URL = %q, want %q", got, want)
	}
}

func TestNPMPackagePURL(t *testing.T) {
	got := npmPackagePURL("@npmcli/package-json", "6.2.0")
	want := "pkg:npm/%40npmcli/package-json@6.2.0"
	if got != want {
		t.Fatalf("package PURL = %q, want %q", got, want)
	}
}

func TestPyPIProvenanceURL(t *testing.T) {
	base, err := url.Parse("https://pypi.org/")
	if err != nil {
		t.Fatal(err)
	}

	got, err := pypiProvenanceURL(base, "Sample_Project", "1.0.0", "sample_project-1.0.0-py3-none-any.whl")
	if err != nil {
		t.Fatal(err)
	}
	want := "https://pypi.org/integrity/sample-project/1.0.0/sample_project-1.0.0-py3-none-any.whl/provenance"
	if got != want {
		t.Fatalf("provenance URL = %q, want %q", got, want)
	}
}

func TestSupportsProvenance(t *testing.T) {
	for _, ecosystem := range []string{"npm", "pypi"} {
		if !SupportsProvenance(ecosystem) {
			t.Fatalf("SupportsProvenance(%q) = false, want true", ecosystem)
		}
	}
	if SupportsProvenance("rubygems") {
		t.Fatal("SupportsProvenance(rubygems) = true, want false")
	}
}
