package apikeys

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

func validateUsageDay(day string) error {
	if len(day) != len(time.DateOnly) {
		return fmt.Errorf("%w: beforeDay must be a valid YYYY-MM-DD date", ErrInvalidInput)
	}
	if _, err := time.Parse(time.DateOnly, day); err != nil {
		return fmt.Errorf("%w: beforeDay must be a valid YYYY-MM-DD date", ErrInvalidInput)
	}
	return nil
}

// UsageDaily tracks UTC daily request counts per (owner, key, day, transport, operation).
type UsageDaily struct {
	OwnerID   string `json:"owner_id"`
	APIKeyID  string `json:"api_key_id"`
	Day       string `json:"day"`
	Transport string `json:"transport"`
	Operation string `json:"operation"`
	Requests  int64  `json:"requests"`
}

// Store defines the persistence contract for API keys and daily usage records.
type Store interface {
	Create(ctx context.Context, key *Key) error
	FindByHash(ctx context.Context, keyHash string) (*Key, error)
	FindByID(ctx context.Context, ownerID, keyID string) (*Key, error)
	ListByOwner(ctx context.Context, ownerID string) ([]*Key, error)
	// TouchUsage increments the key's usage count and advances LastUsedAt and
	// UpdatedAt monotonically so out-of-order concurrent updates never regress timestamps.
	TouchUsage(ctx context.Context, keyID string, usedAt time.Time) (*Key, error)
	SetEnabled(ctx context.Context, ownerID, keyID string, enabled bool, updatedAt time.Time) (*Key, error)
	Revoke(ctx context.Context, ownerID, keyID string, revokedAt time.Time) error
	PruneExpired(ctx context.Context, now time.Time) (int64, error)
	RecordUsage(ctx context.Context, ownerID, keyID, day, transport, operation string) error
	UsageByOwner(ctx context.Context, ownerID string) ([]UsageDaily, error)
	PruneUsageBefore(ctx context.Context, beforeDay string) (int64, error)
}

type usageKey struct {
	ownerID   string
	apiKeyID  string
	day       string
	transport string
	operation string
}

// MemoryStore is a thread-safe in-memory implementation of Store.
type MemoryStore struct {
	mu     sync.RWMutex
	byID   map[string]*Key
	byHash map[string]string
	usage  map[string]map[usageKey]int64
}

// NewMemoryStore creates an initialized, thread-safe MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		byID:   make(map[string]*Key),
		byHash: make(map[string]string),
		usage:  make(map[string]map[usageKey]int64),
	}
}

func (m *MemoryStore) Create(_ context.Context, key *Key) error {
	if key == nil || key.ID == "" || key.KeyHash == "" {
		return fmt.Errorf("%w: key id and key hash are required", ErrInvalidInput)
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.byID[key.ID]; exists {
		return fmt.Errorf("%w: duplicate API key id", ErrInvalidInput)
	}
	if _, exists := m.byHash[key.KeyHash]; exists {
		return fmt.Errorf("%w: duplicate API key hash", ErrInvalidInput)
	}

	cp := key.Clone()
	m.byID[cp.ID] = cp
	m.byHash[cp.KeyHash] = cp.ID
	return nil
}

func (m *MemoryStore) FindByHash(_ context.Context, keyHash string) (*Key, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	id, ok := m.byHash[keyHash]
	if !ok {
		return nil, ErrNotFound
	}
	k, ok := m.byID[id]
	if !ok {
		return nil, ErrNotFound
	}
	return k.Clone(), nil
}

func (m *MemoryStore) FindByID(_ context.Context, ownerID, keyID string) (*Key, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	k, ok := m.byID[keyID]
	if !ok || k.OwnerID != ownerID {
		return nil, ErrNotFound
	}
	return k.Clone(), nil
}

func (m *MemoryStore) snapshotKeysByOwner(ownerID string) []*Key {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]*Key, 0)
	for _, k := range m.byID {
		if k.OwnerID == ownerID {
			out = append(out, k.Clone())
		}
	}
	return out
}

func (m *MemoryStore) ListByOwner(_ context.Context, ownerID string) ([]*Key, error) {
	out := m.snapshotKeysByOwner(ownerID)
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID > out[j].ID
	})
	return out, nil
}

func (m *MemoryStore) TouchUsage(_ context.Context, keyID string, usedAt time.Time) (*Key, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	k, ok := m.byID[keyID]
	if !ok {
		return nil, ErrNotFound
	}
	if k.IsRevoked() {
		return nil, ErrRevokedKey
	}
	if k.IsExpired(usedAt) {
		return nil, ErrExpiredKey
	}
	k.RequestCount++
	ts := usedAt.UTC()
	if k.LastUsedAt == nil || ts.After(*k.LastUsedAt) {
		lastUsed := ts
		k.LastUsedAt = &lastUsed
	}
	if ts.After(k.UpdatedAt) {
		k.UpdatedAt = ts
	}
	return k.Clone(), nil
}

func (m *MemoryStore) SetEnabled(_ context.Context, ownerID, keyID string, enabled bool, updatedAt time.Time) (*Key, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	k, ok := m.byID[keyID]
	if !ok || k.OwnerID != ownerID {
		return nil, ErrNotFound
	}
	k.Enabled = enabled
	ts := updatedAt.UTC()
	if ts.After(k.UpdatedAt) {
		k.UpdatedAt = ts
	}
	return k.Clone(), nil
}

func (m *MemoryStore) Revoke(_ context.Context, ownerID, keyID string, revokedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	k, ok := m.byID[keyID]
	if !ok || k.OwnerID != ownerID {
		return ErrNotFound
	}
	ts := revokedAt.UTC()
	k.Enabled = false
	k.RevokedAt = &ts
	if ts.After(k.UpdatedAt) {
		k.UpdatedAt = ts
	}
	return nil
}

func (m *MemoryStore) PruneExpired(_ context.Context, now time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var pruned int64
	for id, k := range m.byID {
		if k.IsExpired(now) {
			if m.byHash[k.KeyHash] == id {
				delete(m.byHash, k.KeyHash)
			}
			delete(m.byID, id)
			pruned++
		}
	}
	return pruned, nil
}

func (m *MemoryStore) RecordUsage(_ context.Context, ownerID, keyID, day, transport, operation string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	byOwner := m.usage[ownerID]
	if byOwner == nil {
		byOwner = make(map[usageKey]int64)
		m.usage[ownerID] = byOwner
	}
	uk := usageKey{
		ownerID:   ownerID,
		apiKeyID:  keyID,
		day:       day,
		transport: transport,
		operation: operation,
	}
	byOwner[uk]++
	return nil
}

func (m *MemoryStore) snapshotUsageByOwner(ownerID string) []UsageDaily {
	m.mu.RLock()
	defer m.mu.RUnlock()

	byOwner := m.usage[ownerID]
	out := make([]UsageDaily, 0, len(byOwner))
	for uk, count := range byOwner {
		out = append(out, UsageDaily{
			OwnerID:   uk.ownerID,
			APIKeyID:  uk.apiKeyID,
			Day:       uk.day,
			Transport: uk.transport,
			Operation: uk.operation,
			Requests:  count,
		})
	}
	return out
}

func (m *MemoryStore) UsageByOwner(_ context.Context, ownerID string) ([]UsageDaily, error) {
	out := m.snapshotUsageByOwner(ownerID)
	slices.SortFunc(out, func(a, b UsageDaily) int {
		if a.Day != b.Day {
			if a.Day > b.Day {
				return -1
			}
			return 1
		}
		if a.APIKeyID != b.APIKeyID {
			if a.APIKeyID < b.APIKeyID {
				return -1
			}
			return 1
		}
		if a.Operation < b.Operation {
			return -1
		}
		if a.Operation > b.Operation {
			return 1
		}
		return strings.Compare(a.Transport, b.Transport)
	})
	return out, nil
}

func (m *MemoryStore) PruneUsageBefore(_ context.Context, beforeDay string) (int64, error) {
	if err := validateUsageDay(beforeDay); err != nil {
		return 0, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	var pruned int64
	for ownerID, byOwner := range m.usage {
		for uk := range byOwner {
			if uk.day < beforeDay {
				delete(byOwner, uk)
				pruned++
			}
		}
		if len(byOwner) == 0 {
			delete(m.usage, ownerID)
		}
	}
	return pruned, nil
}
