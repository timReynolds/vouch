package truststate

import (
	"context"
	"testing"
	"time"
)

func TestMemoryStore_GetEmpty(t *testing.T) {
	s := NewMemoryStore()
	snap, err := s.Get(context.Background(), "npm", "lodash")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if snap.Found {
		t.Fatalf("expected Found=false for empty store, got %+v", snap)
	}
}

func TestMemoryStore_RoundTrip(t *testing.T) {
	s := NewMemoryStore()
	ctx := context.Background()
	now := time.Date(2026, 5, 14, 10, 0, 0, 0, time.UTC)

	if err := s.Upsert(ctx, "npm", "lodash", "4.17.21", 2, now); err != nil {
		t.Fatalf("Upsert: %v", err)
	}

	snap, err := s.Get(ctx, "npm", "lodash")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !snap.Found || snap.Level != 2 || snap.Version != "4.17.21" || !snap.ObservedAt.Equal(now) {
		t.Errorf("unexpected snapshot: %+v", snap)
	}
}

func TestMemoryStore_MonotonicLevel(t *testing.T) {
	s := NewMemoryStore()
	ctx := context.Background()
	t1 := time.Date(2026, 5, 14, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Hour)

	if err := s.Upsert(ctx, "npm", "lodash", "4.17.21", 2, t1); err != nil {
		t.Fatalf("Upsert level 2: %v", err)
	}
	if err := s.Upsert(ctx, "npm", "lodash", "4.17.22", 1, t2); err != nil {
		t.Fatalf("Upsert level 1: %v", err)
	}

	snap, _ := s.Get(ctx, "npm", "lodash")
	if snap.Level != 2 {
		t.Errorf("expected level to stay at 2, got %d", snap.Level)
	}
	if snap.Version != "4.17.21" {
		t.Errorf("expected version to stay at 4.17.21, got %q", snap.Version)
	}
}

func TestMemoryStore_HigherLevelOverwrites(t *testing.T) {
	s := NewMemoryStore()
	ctx := context.Background()
	t1 := time.Date(2026, 5, 14, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Hour)

	_ = s.Upsert(ctx, "npm", "lodash", "4.17.21", 1, t1)
	_ = s.Upsert(ctx, "npm", "lodash", "4.17.22", 3, t2)

	snap, _ := s.Get(ctx, "npm", "lodash")
	if snap.Level != 3 || snap.Version != "4.17.22" || !snap.ObservedAt.Equal(t2) {
		t.Errorf("expected level=3 version=4.17.22 at t2, got %+v", snap)
	}
}

func TestMemoryStore_DistinctKeys(t *testing.T) {
	s := NewMemoryStore()
	ctx := context.Background()
	now := time.Now().UTC()

	_ = s.Upsert(ctx, "npm", "a", "1.0.0", 1, now)
	_ = s.Upsert(ctx, "npm", "b", "1.0.0", 2, now)
	_ = s.Upsert(ctx, "pypi", "a", "1.0.0", 3, now)

	if snap, _ := s.Get(ctx, "npm", "a"); snap.Level != 1 {
		t.Errorf("npm/a: want 1 got %d", snap.Level)
	}
	if snap, _ := s.Get(ctx, "npm", "b"); snap.Level != 2 {
		t.Errorf("npm/b: want 2 got %d", snap.Level)
	}
	if snap, _ := s.Get(ctx, "pypi", "a"); snap.Level != 3 {
		t.Errorf("pypi/a: want 3 got %d", snap.Level)
	}
}

func TestNoopStore(t *testing.T) {
	s := NewNoopStore()
	snap, err := s.Get(context.Background(), "npm", "lodash")
	if err != nil || snap.Found {
		t.Errorf("noop Get should return zero snapshot, got %+v err=%v", snap, err)
	}
	if err := s.Upsert(context.Background(), "npm", "lodash", "1", 3, time.Now()); err != nil {
		t.Errorf("noop Upsert should not return error, got %v", err)
	}
	snap, _ = s.Get(context.Background(), "npm", "lodash")
	if snap.Found {
		t.Errorf("noop should not retain state, got %+v", snap)
	}
}
