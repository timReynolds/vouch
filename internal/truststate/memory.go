package truststate

import (
	"context"
	"sync"
	"time"
)

// MemoryStore keeps per-package best trust state in process memory. It is
// suitable for single-replica deployments and tests; state is lost when the
// process exits and is not shared with other replicas.
type MemoryStore struct {
	mu    sync.RWMutex
	state map[memKey]Snapshot
}

type memKey struct {
	ecosystem string
	name      string
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{state: make(map[memKey]Snapshot)}
}

func (s *MemoryStore) Get(_ context.Context, ecosystem, name string) (Snapshot, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	snap, ok := s.state[memKey{ecosystem, name}]
	if !ok {
		return Snapshot{}, nil
	}
	snap.Found = true
	return snap, nil
}

func (s *MemoryStore) Upsert(_ context.Context, ecosystem, name, version string, level int, observedAt time.Time) error {
	key := memKey{ecosystem, name}
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, ok := s.state[key]
	if ok && level < existing.Level {
		return nil
	}
	s.state[key] = Snapshot{
		Level:      level,
		Version:    version,
		ObservedAt: observedAt,
		Found:      true,
	}
	return nil
}

func (s *MemoryStore) Close() error { return nil }
