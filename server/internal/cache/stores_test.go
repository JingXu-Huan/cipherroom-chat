package cache

import (
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"chat-server/internal/domain"
)

type fakeClock struct {
	nowMs atomic.Int64
}

func newFakeClock(startMs int64) *fakeClock {
	c := &fakeClock{}
	c.nowMs.Store(startMs)
	return c
}

func (c *fakeClock) NowMs() int64 {
	return c.nowMs.Load()
}

func (c *fakeClock) Advance(d time.Duration) {
	c.nowMs.Add(d.Milliseconds())
}

func TestSessionCacheLifecycleAndEvictionByUser(t *testing.T) {
	sc := NewSessionCache()

	s1 := &domain.Session{
		TokenHash:   []byte{1, 2, 3, 4},
		UserID:      "user-1",
		IP:          "127.0.0.1",
		ExpiresAtMs: 5000,
	}
	s2 := &domain.Session{
		TokenHash:   []byte{5, 6, 7, 8},
		UserID:      "user-1",
		IP:          "127.0.0.2",
		ExpiresAtMs: 9000,
	}
	s3 := &domain.Session{
		TokenHash:   []byte{9, 10, 11, 12},
		UserID:      "user-2",
		IP:          "127.0.0.3",
		ExpiresAtMs: 4000,
	}

	k1 := TokenHashHex(s1.TokenHash)
	k2 := TokenHashHex(s2.TokenHash)
	k3 := TokenHashHex(s3.TokenHash)

	sc.Set(k1, s1)
	sc.Set(k2, s2)
	sc.Set(k3, s3)

	if sc.Len() != 3 {
		t.Fatalf("Len() = %d, want 3", sc.Len())
	}

	// Verify defensive copy on Get
	got, ok := sc.Get(k1)
	if !ok || got.UserID != "user-1" {
		t.Fatalf("Get(k1) = (%+v, %v)", got, ok)
	}
	got.UserID = "mutated"
	gotAgain, _ := sc.Get(k1)
	if gotAgain.UserID != "user-1" {
		t.Fatalf("SessionCache returned shared pointer; mutation leaked")
	}

	// DeleteByUserID evicts ALL sessions for user-1 but keeps user-2
	sc.DeleteByUserID("user-1")
	if _, ok := sc.Get(k1); ok {
		t.Errorf("k1 should have been evicted by DeleteByUserID")
	}
	if _, ok := sc.Get(k2); ok {
		t.Errorf("k2 should have been evicted by DeleteByUserID")
	}
	if _, ok := sc.Get(k3); !ok {
		t.Errorf("k3 (user-2) should remain cached")
	}

	// Re-add k2 (expires 9000) and run Cleanup at 5000 -> k3 (4000) evicted, k2 kept
	sc.Set(k2, s2)
	sc.Cleanup(5000)
	if _, ok := sc.Get(k3); ok {
		t.Errorf("expired k3 should have been cleaned up")
	}
	if _, ok := sc.Get(k2); !ok {
		t.Errorf("non-expired k2 should survive Cleanup")
	}

	// DeleteByTokenHash
	sc.DeleteByTokenHash(k2)
	if sc.Len() != 0 {
		t.Errorf("Len() = %d, want 0", sc.Len())
	}

	// Concurrent safety
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			uid := "u-" + strconv.Itoa(id%3)
			for i := 0; i < 40; i++ {
				key := "tok-" + strconv.Itoa(id) + "-" + strconv.Itoa(i)
				sc.Set(key, &domain.Session{UserID: uid, ExpiresAtMs: int64(1000 + i)})
				sc.Get(key)
				if i%10 == 0 {
					sc.DeleteByUserID(uid)
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestBannedUserCacheTimedExpiryAndLoad(t *testing.T) {
	buc := NewBannedUserCache()

	until := int64(10_000)
	buc.Load(map[string]BanEntry{
		"perm-user":  {Reason: "spam", UntilMs: nil},
		"timed-user": {Reason: "cooling off", UntilMs: &until},
	})
	// Mutating original pointer must not affect cache
	until = 999_999

	if banned, entry, expired := buc.IsBanned("perm-user", 50_000); !banned || expired || entry.Reason != "spam" || entry.UntilMs != nil {
		t.Fatalf("perm-user IsBanned = (%v, %+v, %v), want permanent ban", banned, entry, expired)
	}

	if banned, entry, expired := buc.IsBanned("timed-user", 9_999); !banned || expired || entry.UntilMs == nil || *entry.UntilMs != 10_000 {
		t.Fatalf("timed-user before expiry = (%v, %+v, %v), want active ban", banned, entry, expired)
	}

	// At exact expiration timestamp -> not banned, expired=true for lazy unban
	if banned, entry, expired := buc.IsBanned("timed-user", 10_000); banned || !expired || entry.Reason != "cooling off" {
		t.Fatalf("timed-user at expiry = (%v, %+v, %v), want (false, entry, true)", banned, entry, expired)
	}

	// After Unban -> clean miss
	buc.Unban("timed-user")
	if banned, _, expired := buc.IsBanned("timed-user", 10_000); banned || expired {
		t.Fatalf("timed-user after Unban = (%v, %v), want (false, false)", banned, expired)
	}

	// SetBanned updates existing/new entry
	later := int64(20_000)
	buc.SetBanned("u3", "abuse", &later)
	if banned, entry, expired := buc.IsBanned("u3", 15_000); !banned || expired || entry.Reason != "abuse" {
		t.Fatalf("u3 IsBanned = (%v, %+v, %v)", banned, entry, expired)
	}
}

func TestBannedGroupCache(t *testing.T) {
	bgc := NewBannedGroupCache()
	bgc.Load(map[string]string{"g1": "policy violation"})

	if banned, reason := bgc.IsBanned("g1"); !banned || reason != "policy violation" {
		t.Fatalf("g1 IsBanned = (%v, %q), want (true, policy violation)", banned, reason)
	}
	if banned, _ := bgc.IsBanned("g2"); banned {
		t.Errorf("g2 should not be banned")
	}

	bgc.SetBanned("g2", "illegal content")
	if banned, reason := bgc.IsBanned("g2"); !banned || reason != "illegal content" {
		t.Fatalf("g2 IsBanned = (%v, %q)", banned, reason)
	}

	bgc.Unban("g1")
	if banned, _ := bgc.IsBanned("g1"); banned {
		t.Errorf("g1 should be unbanned")
	}
}

func TestTicketStoreOneTimeAndExpiryAndCapacity(t *testing.T) {
	clk := newFakeClock(1_000_000)
	ts := NewTicketStore(clk)

	ticket, expMs, err := ts.Issue("user-42")
	if err != nil {
		t.Fatalf("Issue error: %v", err)
	}
	if ticket == "" || expMs != clk.NowMs()+30_000 {
		t.Fatalf("unexpected Issue result: ticket=%q expMs=%d", ticket, expMs)
	}

	// First Consume succeeds
	uid, ok := ts.Consume(ticket)
	if !ok || uid != "user-42" {
		t.Fatalf("Consume #1 = (%q, %v), want (user-42, true)", uid, ok)
	}

	// Second Consume must fail (one-time)
	if uid2, ok2 := ts.Consume(ticket); ok2 || uid2 != "" {
		t.Fatalf("Consume #2 replay = (%q, %v), want ('', false)", uid2, ok2)
	}

	// Expiry check
	ticket2, _, err := ts.Issue("user-99")
	if err != nil {
		t.Fatalf("Issue #2 error: %v", err)
	}
	clk.Advance(31 * time.Second)
	if _, ok := ts.Consume(ticket2); ok {
		t.Fatalf("expired ticket should not be consumable")
	}

	// Cleanup check
	_, _, _ = ts.Issue("user-a")
	_, _, _ = ts.Issue("user-b")
	clk.Advance(31 * time.Second)
	ts.Cleanup(clk.NowMs())
	if ts.Len() != 0 {
		t.Errorf("after Cleanup(), Len() = %d, want 0", ts.Len())
	}

	// Capacity protection check
	capped := NewTicketStoreWithOptions(clk, 30*time.Second, 3)
	for i := 0; i < 5; i++ {
		clk.Advance(time.Millisecond)
		if _, _, err := capped.Issue("u-" + strconv.Itoa(i)); err != nil {
			t.Fatalf("capped Issue #%d error: %v", i, err)
		}
	}
	if capped.Len() > 3 {
		t.Errorf("capped TicketStore Len() = %d, exceeds maxEntries 3", capped.Len())
	}
}
