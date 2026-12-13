package apikeys

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestMemoryStoreSnapshotReleasesLockAndStaysIndependent(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := NewMemoryStore()
	base := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

	for i := range 3 {
		if err := store.Create(ctx, &Key{
			ID:        fmt.Sprintf("k-%d", i),
			OwnerID:   "owner-1",
			KeyHash:   fmt.Sprintf("hash-%d", i),
			Enabled:   true,
			CreatedAt: base.Add(time.Duration(i) * time.Minute),
			UpdatedAt: base,
		}); err != nil {
			t.Fatalf("Create k-%d: %v", i, err)
		}
		if err := store.RecordUsage(ctx, "owner-1", fmt.Sprintf("k-%d", i), "2026-12-06", "rest", fmt.Sprintf("op-%d", i)); err != nil {
			t.Fatalf("RecordUsage k-%d: %v", i, err)
		}
	}

	// Verify snapshotKeysByOwner releases the read lock before returning.
	keySnap := store.snapshotKeysByOwner("owner-1")
	if !store.mu.TryLock() {
		t.Fatalf("snapshotKeysByOwner left MemoryStore mutex locked")
	}
	store.mu.Unlock()

	// Mutate store after snapshot; snapshot must remain independent.
	if err := store.Create(ctx, &Key{
		ID:        "k-after",
		OwnerID:   "owner-1",
		KeyHash:   "hash-after",
		Enabled:   true,
		CreatedAt: base.Add(time.Hour),
		UpdatedAt: base.Add(time.Hour),
	}); err != nil {
		t.Fatalf("Create k-after: %v", err)
	}
	if len(keySnap) != 3 {
		t.Fatalf("key snapshot len = %d, want 3 (independent of post-snapshot writes)", len(keySnap))
	}

	// Verify snapshotUsageByOwner releases the read lock before returning.
	usageSnap := store.snapshotUsageByOwner("owner-1")
	if !store.mu.TryLock() {
		t.Fatalf("snapshotUsageByOwner left MemoryStore mutex locked")
	}
	store.mu.Unlock()

	if err := store.RecordUsage(ctx, "owner-1", "k-after", "2026-12-06", "rest", "op-after"); err != nil {
		t.Fatalf("RecordUsage after snapshot: %v", err)
	}
	if len(usageSnap) != 3 {
		t.Fatalf("usage snapshot len = %d, want 3 (independent of post-snapshot writes)", len(usageSnap))
	}
}

func TestMemoryStoreUsagePartitionedAndPrunesEmptyOwnerMaps(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := NewMemoryStore()

	// Populate many unrelated owners alongside a single target owner.
	for i := range 200 {
		if err := store.RecordUsage(ctx, fmt.Sprintf("other-%d", i), "k", "2026-12-01", "rest", "op"); err != nil {
			t.Fatalf("RecordUsage other-%d: %v", i, err)
		}
	}
	if err := store.RecordUsage(ctx, "target", "k-t", "2026-12-06", "rest", "op"); err != nil {
		t.Fatalf("RecordUsage target: %v", err)
	}

	if got := len(store.usage); got != 201 {
		t.Fatalf("owner partition count = %d, want 201", got)
	}
	if got := len(store.usage["target"]); got != 1 {
		t.Fatalf("target partition size = %d, want 1", got)
	}

	// Pruning old entries must also delete empty owner maps from store.usage.
	pruned, err := store.PruneUsageBefore(ctx, "2026-12-05")
	if err != nil || pruned != 200 {
		t.Fatalf("PruneUsageBefore = (%d, %v), want (200, nil)", pruned, err)
	}
	if got := len(store.usage); got != 1 {
		t.Fatalf("remaining owner partitions after prune = %d, want 1 (empty maps should be deleted)", got)
	}
	if _, ok := store.usage["target"]; !ok {
		t.Fatalf("target partition unexpectedly removed")
	}
}
