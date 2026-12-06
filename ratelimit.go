package apikeys

import (
	"slices"
	"sync"
	"time"
)

const exactLogLimitCap = 4096

// RateLimitResult describes the outcome of a sliding-window rate-limit check.
type RateLimitResult struct {
	Allowed    bool
	Limit      int
	Remaining  int
	ResetAt    time.Time
	RetryAfter time.Duration
}

type windowBucket struct {
	// For limits <= exactLogLimitCap we keep exact timestamps for a true sliding window.
	timestamps []time.Time

	// Fallback weighted sliding-window counters when limit > exactLogLimitCap to keep memory O(1).
	windowStart time.Time
	prevCount   int
	currCount   int

	lastSeen  time.Time
	expiresAt time.Time
}

// SlidingWindowLimiter is a thread-safe, memory-bounded per-key sliding-window rate limiter.
type SlidingWindowLimiter struct {
	mu         sync.Mutex
	maxEntries int
	buckets    map[string]*windowBucket
}

// NewSlidingWindowLimiter creates a memory-bounded sliding-window rate limiter.
// If maxEntries <= 0, DefaultMaxRateLimitEntries is used.
func NewSlidingWindowLimiter(maxEntries int) *SlidingWindowLimiter {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxRateLimitEntries
	}
	return &SlidingWindowLimiter{
		maxEntries: maxEntries,
		buckets:    make(map[string]*windowBucket),
	}
}

// Allow checks and records one request for keyID at instant now against (limit, window).
// If limit <= 0 or window <= 0, the request is allowed without throttling.
func (l *SlidingWindowLimiter) Allow(keyID string, limit int, window time.Duration, now time.Time) RateLimitResult {
	if limit <= 0 || window <= 0 {
		return RateLimitResult{
			Allowed:   true,
			Limit:     0,
			Remaining: 0,
			ResetAt:   now,
		}
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[keyID]
	if !ok {
		if len(l.buckets) >= l.maxEntries {
			l.evictLocked(now)
		}
		b = &windowBucket{}
		l.buckets[keyID] = b
	}
	if now.After(b.lastSeen) {
		b.lastSeen = now
	}
	if exp := now.Add(window); exp.After(b.expiresAt) {
		b.expiresAt = exp
	}

	if limit <= exactLogLimitCap {
		return l.allowExactLocked(b, limit, window, now)
	}
	return l.allowApproxLocked(b, limit, window, now)
}

func (l *SlidingWindowLimiter) allowExactLocked(b *windowBucket, limit int, window time.Duration, now time.Time) RateLimitResult {
	cutoff := now.Add(-window)
	// Prune timestamps strictly at or before cutoff (window is (now-window, now]).
	keep := 0
	for keep < len(b.timestamps) && !b.timestamps[keep].After(cutoff) {
		keep++
	}
	if keep > 0 {
		remaining := copy(b.timestamps, b.timestamps[keep:])
		b.timestamps = b.timestamps[:remaining]
	}

	if len(b.timestamps) >= limit {
		oldest := b.timestamps[0]
		resetAt := oldest.Add(window)
		retryAfter := resetAt.Sub(now)
		if retryAfter < 0 {
			retryAfter = 0
		}
		return RateLimitResult{
			Allowed:    false,
			Limit:      limit,
			Remaining:  0,
			ResetAt:    resetAt,
			RetryAfter: retryAfter,
		}
	}

	if len(b.timestamps) == 0 || !now.Before(b.timestamps[len(b.timestamps)-1]) {
		b.timestamps = append(b.timestamps, now)
	} else {
		idx, _ := slices.BinarySearchFunc(b.timestamps, now, func(a, target time.Time) int {
			return a.Compare(target)
		})
		b.timestamps = slices.Insert(b.timestamps, idx, now)
	}
	resetAt := b.timestamps[0].Add(window)
	return RateLimitResult{
		Allowed:   true,
		Limit:     limit,
		Remaining: limit - len(b.timestamps),
		ResetAt:   resetAt,
	}
}

func (l *SlidingWindowLimiter) allowApproxLocked(b *windowBucket, limit int, window time.Duration, now time.Time) RateLimitResult {
	if b.windowStart.IsZero() {
		b.windowStart = now.Truncate(window)
	}
	currentStart := now.Truncate(window)
	if currentStart.After(b.windowStart) {
		elapsedWindows := currentStart.Sub(b.windowStart) / window
		if elapsedWindows == 1 {
			b.prevCount = b.currCount
		} else {
			b.prevCount = 0
		}
		b.currCount = 0
		b.windowStart = currentStart
	}

	elapsed := now.Sub(b.windowStart)
	weight := float64(window-elapsed) / float64(window)
	if weight < 0 {
		weight = 0
	} else if weight > 1 {
		weight = 1
	}
	estimated := float64(b.currCount) + float64(b.prevCount)*weight
	resetAt := b.windowStart.Add(window)

	if int(estimated) >= limit {
		retryAfter := resetAt.Sub(now)
		if retryAfter < 0 {
			retryAfter = 0
		}
		return RateLimitResult{
			Allowed:    false,
			Limit:      limit,
			Remaining:  0,
			ResetAt:    resetAt,
			RetryAfter: retryAfter,
		}
	}

	b.currCount++
	rem := limit - int(float64(b.currCount)+float64(b.prevCount)*weight)
	if rem < 0 {
		rem = 0
	}
	return RateLimitResult{
		Allowed:   true,
		Limit:     limit,
		Remaining: rem,
		ResetAt:   resetAt,
	}
}

func (l *SlidingWindowLimiter) evictLocked(now time.Time) {
	// First pass: remove only entries whose own rate-limit window has fully expired.
	for id, bucket := range l.buckets {
		if !bucket.expiresAt.After(now) {
			delete(l.buckets, id)
		}
	}
	if len(l.buckets) < l.maxEntries {
		return
	}

	// Second pass: evict the least recently seen entry to strictly preserve the bound.
	var oldestID string
	var oldestTime time.Time
	first := true
	for id, bucket := range l.buckets {
		if first || bucket.lastSeen.Before(oldestTime) {
			oldestID = id
			oldestTime = bucket.lastSeen
			first = false
		}
	}
	if oldestID != "" {
		delete(l.buckets, oldestID)
	}
}

// Len returns the number of active key entries currently tracked by the limiter.
func (l *SlidingWindowLimiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

// Reset removes tracked rate-limit state for keyID.
func (l *SlidingWindowLimiter) Reset(keyID string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.buckets, keyID)
}
