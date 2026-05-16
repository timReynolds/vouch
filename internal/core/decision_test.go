package core

import "testing"

func TestVerificationResult_TrustLevel(t *testing.T) {
	tests := []struct {
		name   string
		result VerificationResult
		want   int
	}{
		{
			name:   "empty result",
			result: VerificationResult{},
			want:   TrustLevelNone,
		},
		{
			name: "hash only",
			result: VerificationResult{
				Hash: VerificationOK,
			},
			want: TrustLevelHash,
		},
		{
			name: "hash plus provenance",
			result: VerificationResult{
				Hash:       VerificationOK,
				Provenance: VerificationOK,
			},
			want: TrustLevelProvenance,
		},
		{
			name: "not_required does not count",
			result: VerificationResult{
				Hash:       VerificationOK,
				Provenance: VerificationNotRequired,
			},
			want: TrustLevelHash,
		},
		{
			name: "invalid provenance does not count",
			result: VerificationResult{
				Hash:       VerificationOK,
				Provenance: VerificationInvalid,
			},
			want: TrustLevelHash,
		},
		{
			name: "missing hash still allows provenance level when provenance ok",
			result: VerificationResult{
				Provenance: VerificationOK,
			},
			want: TrustLevelProvenance,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.result.TrustLevel(); got != tt.want {
				t.Errorf("TrustLevel() = %d, want %d", got, tt.want)
			}
		})
	}
}
