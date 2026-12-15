package security

import (
	"context"
	"math"
	"sync"
	"time"

	"chat-server/internal/domain"
)

const (
	rateLimitShards          = 64
	defaultCleanupInterval   = 5 * time.Minute
	minBucketWindowMillis    = 1
)

type tokenBucket struct {
	tokens       float64
	lastRefillMs int64
	windowMs     int64
}

type rateLimitShard struct {
	mu      sync.Mutex
	buckets map[string]*tokenBucket
}

// RateLimiter is a concurrent-safe sharded in-memory token bucket rate limiter
// with periodic expiration cleanup.
type RateLimiter struct {
	clock  domain.Clock
	shards [rateLimitShards]rateLimitShard
}

// NewRateLimiter constructs a RateLimiter. If clock is nil, domain.SystemClock is used.
func NewRateLimiter(clock domain.Clock) *RateLimiter {
	if clock == nil {
		clock = domain.SystemClock{}
	}
	rl := &RateLimiter{clock: clock}
	for i := range rl.shards {
		rl.shards[i].buckets = make(map[string]*tokenBucket)
	}
	return rl
}

// Allow consumes 1 token for key under the given (limit, window) policy.
// When denied, retryAfterSec indicates the minimum whole seconds until 1 token is available.
func (r *RateLimiter) Allow(key string, limit int, window time.Duration) (allowed bool, retryAfterSec int) {
	if window <= 0 {
		return true, 0
	}
	if limit <= 0 {
		sec := int(math.Ceil(window.Seconds()))
		if sec < 1 {
			sec = 1
		}
		return false, sec
	}

	windowMs := window.Milliseconds()
	if windowMs < minBucketWindowMillis {
		windowMs = minBucketWindowMillis
	}
	nowMs := r.clock.NowMs()
	capacity := float64(limit)
	ratePerMs := capacity / float64(windowMs)

	shard := &r.shards[fnv1aShard(key)]
	shard.mu.Lock()
	defer shard.mu.Unlock()

	b, ok := shard.buckets[key]
	if !ok {
		shard.buckets[key] = &tokenBucket{
			tokens:       capacity - 1.0,
			lastRefillMs: nowMs,
			windowMs:     windowMs,
		}
		return true, 0
	}

	if elapsed := nowMs - b.lastRefillMs; elapsed > 0 {
		b.tokens += float64(elapsed) * ratePerMs
		if b.tokens > capacity {
			b.tokens = capacity
		}
		b.lastRefillMs = nowMs
	}
	if b.tokens > capacity {
		b.tokens = capacity
	}
	b.windowMs = windowMs

	if b.tokens >= 1.0 {
		b.tokens -= 1.0
		return true, 0
	}

	deficit := 1.0 - b.tokens
	waitMs := deficit / ratePerMs
	sec := int(math.Ceil(waitMs / 1000.0))
	if sec < 1 {
		sec = 1
	}
	return false, sec
}

// Cleanup evicts idle buckets that have fully refilled (idle for at least one window).
func (r *RateLimiter) Cleanup() {
	nowMs := r.clock.NowMs()
	for i := range r.shards {
		shard := &r.shards[i]
		shard.mu.Lock()
		for k, b := range shard.buckets {
			if nowMs-b.lastRefillMs >= b.windowMs {
				delete(shard.buckets, k)
			}
		}
		shard.mu.Unlock()
	}
}

// StartCleanup runs periodic Cleanup in a background goroutine until ctx is canceled.
func (r *RateLimiter) StartCleanup(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = defaultCleanupInterval
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				r.Cleanup()
			}
		}
	}()
}

// Len returns the total number of active buckets across all shards.
func (r *RateLimiter) Len() int {
	total := 0
	for i := range r.shards {
		shard := &r.shards[i]
		shard.mu.Lock()
		total += len(shard.buckets)
		shard.mu.Unlock()
	}
	return total
}

func fnv1aShard(key string) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for i := 0; i < len(key); i++ {
		h ^= uint64(key[i])
		h *= prime64
	}
	return h & (rateLimitShards - 1)
}
