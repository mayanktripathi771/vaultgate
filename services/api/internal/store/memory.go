package store

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/vaultgate/api/internal/model"
)

// MemoryStore implements ShareStore, AuditStore, BlobStore, and ScanQueue for unit tests.
type MemoryStore struct {
	mu      sync.Mutex
	shares  map[string]model.Share
	audits  map[string][]model.AuditEvent
	objects map[string]int64
	Jobs    []model.ScanJob
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		shares:  make(map[string]model.Share),
		audits:  make(map[string][]model.AuditEvent),
		objects: make(map[string]int64),
	}
}

func (m *MemoryStore) SeedObject(key string, size int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.objects[key] = size
}

func (m *MemoryStore) Create(_ context.Context, share model.Share) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.shares[share.ShareID] = share
	return nil
}

func (m *MemoryStore) Get(_ context.Context, shareID string) (model.Share, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.shares[shareID]
	if !ok {
		return model.Share{}, ErrNotFound
	}
	return s, nil
}

func (m *MemoryStore) ListByOwner(_ context.Context, ownerID string) ([]model.Share, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]model.Share, 0)
	for _, s := range m.shares {
		if s.OwnerID == ownerID {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out, nil
}

func (m *MemoryStore) UpdateStatus(_ context.Context, shareID string, status model.ShareStatus) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.shares[shareID]
	if !ok {
		return ErrNotFound
	}
	s.Status = status
	m.shares[shareID] = s
	return nil
}

func (m *MemoryStore) IncrementDownloadAtomic(_ context.Context, shareID string, nowEpoch int64) (model.Share, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.shares[shareID]
	if !ok {
		return model.Share{}, ErrNotFound
	}
	if s.Status != model.StatusReady || s.ExpiresAt <= nowEpoch {
		return model.Share{}, ErrShareUnavailable
	}
	if s.Policy.MaxDownloads > 0 && s.DownloadCount >= s.Policy.MaxDownloads {
		return model.Share{}, ErrDownloadLimitExceeded
	}
	s.DownloadCount++
	m.shares[shareID] = s
	return s, nil
}

func (m *MemoryStore) Append(_ context.Context, event model.AuditEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audits[event.ShareID] = append(m.audits[event.ShareID], event)
	return nil
}

func (m *MemoryStore) ListByShare(_ context.Context, shareID string) ([]model.AuditEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	events := m.audits[shareID]
	out := make([]model.AuditEvent, len(events))
	copy(out, events)
	return out, nil
}

func (m *MemoryStore) PresignPut(_ context.Context, key, _ string, _ time.Duration) (string, error) {
	return "https://local-s3.test/put/" + key, nil
}

func (m *MemoryStore) PresignGet(_ context.Context, key, _ string, _ time.Duration) (string, error) {
	return "https://local-s3.test/get/" + key, nil
}

func (m *MemoryStore) HeadObject(_ context.Context, key string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	size, ok := m.objects[key]
	if !ok {
		return 0, ErrNotFound
	}
	return size, nil
}

func (m *MemoryStore) DeleteObject(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.objects, key)
	return nil
}

func (m *MemoryStore) EnqueueScan(_ context.Context, job model.ScanJob) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Jobs = append(m.Jobs, job)
	return nil
}
