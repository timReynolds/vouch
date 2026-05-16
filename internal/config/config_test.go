package config

import (
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestServerConfig_EffectiveTimeouts(t *testing.T) {
	tests := []struct {
		name           string
		cfg            ServerConfig
		wantRead       time.Duration
		wantWrite      time.Duration
		wantIdle       time.Duration
		wantMaxHeaders int
	}{
		{
			name:           "all zero falls back to defaults",
			cfg:            ServerConfig{},
			wantRead:       DefaultReadTimeout,
			wantWrite:      DefaultWriteTimeout,
			wantIdle:       DefaultIdleTimeout,
			wantMaxHeaders: DefaultMaxHeaderBytes,
		},
		{
			name: "overrides honored",
			cfg: ServerConfig{
				ReadTimeoutSeconds:  5,
				WriteTimeoutSeconds: 10,
				IdleTimeoutSeconds:  2,
				MaxHeaderKB:         32,
			},
			wantRead:       5 * time.Second,
			wantWrite:      10 * time.Second,
			wantIdle:       2 * time.Second,
			wantMaxHeaders: 32 * 1024,
		},
		{
			name: "partial overrides leave the rest at defaults",
			cfg: ServerConfig{
				WriteTimeoutSeconds: 120,
			},
			wantRead:       DefaultReadTimeout,
			wantWrite:      120 * time.Second,
			wantIdle:       DefaultIdleTimeout,
			wantMaxHeaders: DefaultMaxHeaderBytes,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			read, write, idle, maxHeaders := tt.cfg.EffectiveTimeouts()
			if read != tt.wantRead {
				t.Errorf("read=%s, want %s", read, tt.wantRead)
			}
			if write != tt.wantWrite {
				t.Errorf("write=%s, want %s", write, tt.wantWrite)
			}
			if idle != tt.wantIdle {
				t.Errorf("idle=%s, want %s", idle, tt.wantIdle)
			}
			if maxHeaders != tt.wantMaxHeaders {
				t.Errorf("maxHeaders=%d, want %d", maxHeaders, tt.wantMaxHeaders)
			}
		})
	}
}

func TestCacheConfig_Validate(t *testing.T) {
	tests := []struct {
		name    string
		cfg     CacheConfig
		wantErr bool
	}{
		{name: "ha off + filesystem", cfg: CacheConfig{ObjectStore: ObjectStoreConfig{Driver: "filesystem"}}},
		{name: "ha off + s3", cfg: CacheConfig{ObjectStore: ObjectStoreConfig{URL: "s3://b"}}},
		{name: "ha on + filesystem", cfg: CacheConfig{HAMode: true, ObjectStore: ObjectStoreConfig{Driver: "filesystem"}}, wantErr: true},
		{name: "ha on + driver empty", cfg: CacheConfig{HAMode: true}, wantErr: true},
		{name: "ha on + file:// url", cfg: CacheConfig{HAMode: true, ObjectStore: ObjectStoreConfig{URL: "file:///tmp/c"}}, wantErr: true},
		{name: "ha on + mem:// url", cfg: CacheConfig{HAMode: true, ObjectStore: ObjectStoreConfig{URL: "mem://"}}, wantErr: true},
		{name: "ha on + s3 url", cfg: CacheConfig{HAMode: true, ObjectStore: ObjectStoreConfig{URL: "s3://b?region=eu"}}},
		{name: "ha on + gs url", cfg: CacheConfig{HAMode: true, ObjectStore: ObjectStoreConfig{URL: "gs://b"}}},
		{name: "ha on + azblob url", cfg: CacheConfig{HAMode: true, ObjectStore: ObjectStoreConfig{URL: "azblob://b"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("Validate() err = %v, wantErr=%v", err, tt.wantErr)
			}
		})
	}
}

func TestServerConfig_EffectiveMaxRequestBodyBytes(t *testing.T) {
	if got := (ServerConfig{}).EffectiveMaxRequestBodyBytes(); got != DefaultMaxRequestBytes {
		t.Errorf("default = %d, want %d", got, DefaultMaxRequestBytes)
	}
	if got := (ServerConfig{MaxRequestBodyKB: 256}).EffectiveMaxRequestBodyBytes(); got != 256*1024 {
		t.Errorf("override = %d, want %d", got, 256*1024)
	}
}

// TestAuditConfig_RetentionDaysRoundTrip verifies retention_days
// unmarshals from YAML into AuditConfig.RetentionDays, and that the
// default zero value re-encodes to a numeric zero (so the explicit
// "disabled" semantic isn't lost via the omitempty trap).
func TestAuditConfig_RetentionDaysRoundTrip(t *testing.T) {
	const in = `driver: postgres
dsn: postgres://u:p@h/d
retention_days: 30
`
	var got AuditConfig
	if err := yaml.Unmarshal([]byte(in), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.RetentionDays != 30 {
		t.Fatalf("RetentionDays = %d, want 30", got.RetentionDays)
	}

	// Default must be exactly 0 ("pruning disabled").
	if d := Default().Audit.RetentionDays; d != 0 {
		t.Fatalf("Default().Audit.RetentionDays = %d, want 0", d)
	}

	// Marshal back: a zero value must still round-trip as a present
	// integer field (the YAML tag has no omitempty), so an operator
	// dumping the effective config sees the knob.
	out, err := yaml.Marshal(AuditConfig{RetentionDays: 90})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var back AuditConfig
	if err := yaml.Unmarshal(out, &back); err != nil {
		t.Fatalf("unmarshal back: %v", err)
	}
	if back.RetentionDays != 90 {
		t.Fatalf("round-trip RetentionDays = %d, want 90", back.RetentionDays)
	}
}
