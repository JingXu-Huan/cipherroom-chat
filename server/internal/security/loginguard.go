package security

import (
	"context"
	"math"
	"strings"
	"sync"
	"time"

	"chat-server/internal/domain"
)

const (
	loginChallengeThreshold = 3
	loginLockThreshold      = 5
	loginMaxLockMinutes     = 30
	loginGuardIdleTTLMs     = int64(time.Hour / time.Millisecond)
)

type loginAttemptState struct {
	failures      int
	lockedUntilMs int64
	lastFailMs    int64
}

// LoginGuard tracks per-account consecutive login failures, challenge trigger thresholds,
// and exponential backoff lockouts in memory.
type LoginGuard struct {
	mu      sync.Mutex
	clock   domain.Clock
	entries map[string]*loginAttemptState
}

// NewLoginGuard creates a LoginGuard. If clock is nil, domain.SystemClock is used.
func NewLoginGuard(clock domain.Clock) *LoginGuard {
	if clock == nil {
		clock = domain.SystemClock{}
	}
	return &LoginGuard{
		clock:   clock,
		entries: make(map[string]*loginAttemptState),
	}
}

// NeedsChallenge returns true if usernameLower has >= 3 consecutive login failures.
func (g *LoginGuard) NeedsChallenge(usernameLower string) bool {
	key := strings.ToLower(strings.TrimSpace(usernameLower))
	if key == "" {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	st, ok := g.entries[key]
	return ok && st.failures >= loginChallengeThreshold
}

// CheckLocked reports whether usernameLower is currently locked out and the remaining
// lockout duration in whole seconds (rounded up, minimum 1 when locked).
func (g *LoginGuard) CheckLocked(usernameLower string) (locked bool, retryAfterSec int) {
	key := strings.ToLower(strings.TrimSpace(usernameLower))
	if key == "" {
		return false, 0
	}
	nowMs := g.clock.NowMs()

	g.mu.Lock()
	defer g.mu.Unlock()
	st, ok := g.entries[key]
	if !ok || st.lockedUntilMs <= nowMs {
		return false, 0
	}
	remainMs := st.lockedUntilMs - nowMs
	sec := int(math.Ceil(float64(remainMs) / 1000.0))
	if sec < 1 {
		sec = 1
	}
	return true, sec
}

// RecordFailure increments the consecutive failure count for usernameLower and applies
// exponential backoff lockout starting at 5 failures: min(30, 1<<(failures-5)) minutes.
func (g *LoginGuard) RecordFailure(usernameLower string) {
	key := strings.ToLower(strings.TrimSpace(usernameLower))
	if key == "" {
		return
	}
	nowMs := g.clock.NowMs()

	g.mu.Lock()
	defer g.mu.Unlock()

	st, ok := g.entries[key]
	if !ok {
		st = &loginAttemptState{}
		g.entries[key] = st
	}
	st.failures++
	st.lastFailMs = nowMs

	if st.failures >= loginLockThreshold {
		shift := st.failures - loginLockThreshold
		lockMinutes := loginMaxLockMinutes
		if shift < 5 {
			if m := 1 << shift; m < lockMinutes {
				lockMinutes = m
			}
		}
		st.lockedUntilMs = nowMs + int64(lockMinutes)*60*1000
	}
}

// RecordSuccess clears all failure and lockout state for usernameLower.
func (g *LoginGuard) RecordSuccess(usernameLower string) {
	key := strings.ToLower(strings.TrimSpace(usernameLower))
	if key == "" {
		return
	}
	g.mu.Lock()
	delete(g.entries, key)
	g.mu.Unlock()
}

// Cleanup evicts unlocked entries that have been idle longer than 1 hour.
func (g *LoginGuard) Cleanup() {
	nowMs := g.clock.NowMs()
	g.mu.Lock()
	for k, st := range g.entries {
		if st.lockedUntilMs <= nowMs && nowMs-st.lastFailMs >= loginGuardIdleTTLMs {
			delete(g.entries, k)
		}
	}
	g.mu.Unlock()
}

// StartCleanup runs periodic Cleanup until ctx is canceled.
func (g *LoginGuard) StartCleanup(ctx context.Context, interval time.Duration) {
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
				g.Cleanup()
			}
		}
	}()
}

// Len returns the number of tracked account states.
func (g *LoginGuard) Len() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.entries)
}
