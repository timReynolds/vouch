package rubygems

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestLookupPublishTime_Success(t *testing.T) {
	t.Parallel()
	body := `[
		{"number": "1.0.0", "created_at": "2024-01-02T03:04:05.000Z"},
		{"number": "1.0.1", "created_at": "2026-04-01T12:34:56.789Z"}
	]`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/versions/rails.json" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}))
	defer server.Close()

	a := newAdapterWithAPI("/rubygems/", server.URL)
	got, ok, err := a.LookupPublishTime(context.Background(), "rails", "1.0.1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !ok {
		t.Fatal("expected ok=true")
	}
	want, _ := time.Parse(time.RFC3339Nano, "2026-04-01T12:34:56.789Z")
	if !got.Equal(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestLookupPublishTime_404(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer server.Close()

	a := newAdapterWithAPI("/rubygems/", server.URL)
	_, ok, err := a.LookupPublishTime(context.Background(), "missing", "1.0.0")
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if ok {
		t.Fatal("expected ok=false on 404")
	}
}

func TestLookupPublishTime_MalformedBody(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `not json`)
	}))
	defer server.Close()

	a := newAdapterWithAPI("/rubygems/", server.URL)
	_, ok, err := a.LookupPublishTime(context.Background(), "rails", "1.0.0")
	if err == nil {
		t.Fatal("expected parse error")
	}
	if ok {
		t.Fatal("expected ok=false")
	}
}

func TestLookupPublishTime_VersionMissing(t *testing.T) {
	t.Parallel()
	body := `[{"number": "1.0.0", "created_at": "2024-01-02T03:04:05Z"}]`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	defer server.Close()

	a := newAdapterWithAPI("/rubygems/", server.URL)
	_, ok, err := a.LookupPublishTime(context.Background(), "rails", "9.9.9")
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if ok {
		t.Fatal("expected ok=false when version not in payload")
	}
}

func TestLookupPublishTime_Cached(t *testing.T) {
	t.Parallel()
	var hits int32
	body := `[{"number": "1.0.0", "created_at": "2024-01-02T03:04:05Z"}]`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = io.WriteString(w, body)
	}))
	defer server.Close()

	a := newAdapterWithAPI("/rubygems/", server.URL)
	for i := 0; i < 3; i++ {
		_, ok, err := a.LookupPublishTime(context.Background(), "rails", "1.0.0")
		if err != nil || !ok {
			t.Fatalf("call %d: ok=%v err=%v", i, ok, err)
		}
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("upstream hit %d times, want 1", got)
	}
}
