package security

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"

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

func TestPasswordHashingAndCLIDerivation(t *testing.T) {
	authSalt := []byte("0123456789abcdef")
	verifier := DeriveClientAuthVerifierForCLI("MySecretPass!42", authSalt)
	if len(verifier) != 32 {
		t.Fatalf("verifier len = %d, want 32", len(verifier))
	}

	// Verify exact byte-level conformance with api-contract.md 2.1
	expectedSaltInput := append([]byte("chat-auth-v1:"), authSalt...)
	expectedVerifier := argon2.IDKey([]byte("MySecretPass!42"), expectedSaltInput, 2, 32768, 1, 32)
	if !bytes.Equal(verifier, expectedVerifier) {
		t.Fatalf("DeriveClientAuthVerifierForCLI does not match api-contract.md 2.1 spec")
	}

	hash1, err := HashAuthVerifier(verifier)
	if err != nil {
		t.Fatalf("HashAuthVerifier error: %v", err)
	}
	hash2, err := HashAuthVerifier(verifier)
	if err != nil {
		t.Fatalf("HashAuthVerifier second call error: %v", err)
	}

	if !strings.HasPrefix(hash1, "$argon2id$v=19$m=65536,t=3,p=1$") {
		t.Errorf("unexpected PHC prefix: %s", hash1)
	}
	if hash1 == hash2 {
		t.Errorf("expected unique random salt per HashAuthVerifier call")
	}

	ok, err := VerifyAuthVerifier(verifier, hash1)
	if err != nil || !ok {
		t.Fatalf("VerifyAuthVerifier(valid) = (%v, %v), want (true, nil)", ok, err)
	}

	wrongVerifier := DeriveClientAuthVerifierForCLI("WrongPassword!42", authSalt)
	ok, err = VerifyAuthVerifier(wrongVerifier, hash1)
	if err != nil || ok {
		t.Fatalf("VerifyAuthVerifier(wrong) = (%v, %v), want (false, nil)", ok, err)
	}

	if _, err := VerifyAuthVerifier(verifier, "invalid-hash-format"); err == nil {
		t.Errorf("expected error for malformed PHC hash")
	}
	if _, err := HashAuthVerifier(nil); err == nil {
		t.Errorf("expected error for empty verifier")
	}
}

func TestFakeAuthSaltAndTokens(t *testing.T) {
	pepper1 := []byte("pepper-one-32-bytes-secret-key!!")
	pepper2 := []byte("pepper-two-32-bytes-secret-key!!")

	s1 := FakeAuthSalt(pepper1, "alice")
	s2 := FakeAuthSalt(pepper1, "ALICE")
	s3 := FakeAuthSalt(pepper1, "bob")
	s4 := FakeAuthSalt(pepper2, "alice")

	if len(s1) != 16 {
		t.Fatalf("FakeAuthSalt len = %d, want 16", len(s1))
	}
	if !bytes.Equal(s1, s2) {
		t.Errorf("FakeAuthSalt should be deterministic and case-insensitive")
	}
	if bytes.Equal(s1, s3) {
		t.Errorf("FakeAuthSalt should differ across usernames")
	}
	if bytes.Equal(s1, s4) {
		t.Errorf("FakeAuthSalt should differ across peppers")
	}

	raw1, hash1, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken error: %v", err)
	}
	raw2, hash2, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken second call error: %v", err)
	}
	if raw1 == raw2 || bytes.Equal(hash1, hash2) {
		t.Errorf("GenerateToken produced duplicate token")
	}
	if len(hash1) != 32 {
		t.Errorf("token hash len = %d, want 32", len(hash1))
	}
	if !bytes.Equal(hash1, HashToken(raw1)) {
		t.Errorf("HashToken(raw) != hash from GenerateToken")
	}
}

func TestVerifyEd25519KeyBinding(t *testing.T) {
	signPub, signPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	dhPub := make([]byte, 32)
	if _, err := rand.Read(dhPub); err != nil {
		t.Fatalf("rand dhPub: %v", err)
	}

	userID := "0195a1b2-c3d4-7000-8000-000000000001"
	keyVersion := 2
	msg := append([]byte("chat-ik-dh-v1:"+userID+":"+strconv.Itoa(keyVersion)+":"), dhPub...)
	sig := ed25519.Sign(signPriv, msg)

	if !VerifyEd25519KeyBinding(userID, keyVersion, signPub, dhPub, sig) {
		t.Fatalf("expected valid Ed25519 key binding to verify")
	}

	// Tampered userID
	if VerifyEd25519KeyBinding("other-user", keyVersion, signPub, dhPub, sig) {
		t.Errorf("expected verification to fail on tampered userID")
	}
	// Tampered keyVersion
	if VerifyEd25519KeyBinding(userID, keyVersion+1, signPub, dhPub, sig) {
		t.Errorf("expected verification to fail on tampered keyVersion")
	}
	// Tampered dhPub
	tamperedDH := append([]byte(nil), dhPub...)
	tamperedDH[0] ^= 0xFF
	if VerifyEd25519KeyBinding(userID, keyVersion, signPub, tamperedDH, sig) {
		t.Errorf("expected verification to fail on tampered dhPub")
	}
	// Tampered signature
	tamperedSig := append([]byte(nil), sig...)
	tamperedSig[63] ^= 0x01
	if VerifyEd25519KeyBinding(userID, keyVersion, signPub, dhPub, tamperedSig) {
		t.Errorf("expected verification to fail on tampered signature")
	}
	// Invalid lengths
	if VerifyEd25519KeyBinding(userID, keyVersion, signPub[:16], dhPub, sig) {
		t.Errorf("expected verification to fail on short signPub")
	}
	if VerifyEd25519KeyBinding(userID, 0, signPub, dhPub, sig) {
		t.Errorf("expected verification to fail on keyVersion=0")
	}
}

func TestRateLimiter(t *testing.T) {
	clk := newFakeClock(1_000_000)
	rl := NewRateLimiter(clk)

	// Allow 3 requests per 60s
	for i := 0; i < 3; i++ {
		allowed, retry := rl.Allow("reg:127.0.0.1", 3, time.Minute)
		if !allowed || retry != 0 {
			t.Fatalf("req %d: got (%v, %d), want (true, 0)", i+1, allowed, retry)
		}
	}

	// 4th request must be denied with retryAfterSec == 20 (60s / 3 = 20s per token)
	allowed, retry := rl.Allow("reg:127.0.0.1", 3, time.Minute)
	if allowed || retry < 1 {
		t.Fatalf("4th req: got (%v, %d), want (false, >=1)", allowed, retry)
	}

	// Separate key unaffected
	if ok, _ := rl.Allow("reg:10.0.0.2", 3, time.Minute); !ok {
		t.Errorf("separate key should be allowed")
	}

	// Advance 20s -> 1 token refilled
	clk.Advance(20 * time.Second)
	if ok, _ := rl.Allow("reg:127.0.0.1", 3, time.Minute); !ok {
		t.Errorf("expected 1 token refilled after 20s")
	}

	// Advance past full window -> Cleanup evicts idle buckets
	clk.Advance(61 * time.Second)
	rl.Cleanup()
	if rl.Len() != 0 {
		t.Errorf("after Cleanup(), Len() = %d, want 0", rl.Len())
	}

	// Concurrent access sanity
	ctx, cancel := context.WithCancel(context.Background())
	rl.StartCleanup(ctx, 10*time.Millisecond)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			key := "concurrent:" + strconv.Itoa(id%3)
			for i := 0; i < 50; i++ {
				rl.Allow(key, 10, time.Second)
			}
		}(g)
	}
	wg.Wait()
	cancel()
}

func solvePoWForTest(seed string, difficulty int) string {
	for i := 0; ; i++ {
		nonce := strconv.Itoa(i)
		if VerifyPoW(seed, nonce, difficulty) {
			return nonce
		}
	}
}

func TestChallengeStoreSVGAndPoW(t *testing.T) {
	clk := newFakeClock(1_700_000_000_000)
	store := NewChallengeStore(10, clk)

	view, err := store.Create()
	if err != nil {
		t.Fatalf("Create() error: %v", err)
	}
	if view.ChallengeID == "" || len(view.PoWSeed) != 32 || view.PoWDifficulty != 10 {
		t.Fatalf("unexpected ChallengeView: %+v", view)
	}
	if view.ExpiresAtMs != clk.NowMs()+3*60*1000 {
		t.Errorf("ExpiresAtMs = %d, want %d", view.ExpiresAtMs, clk.NowMs()+3*60*1000)
	}

	const prefix = "data:image/svg+xml;base64,"
	if !strings.HasPrefix(view.SVGDataURL, prefix) {
		t.Fatalf("SVGDataURL missing data URL prefix: %q", view.SVGDataURL)
	}
	svgBytes, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(view.SVGDataURL, prefix))
	if err != nil {
		t.Fatalf("decode SVG base64: %v", err)
	}
	svgStr := string(svgBytes)
	if !strings.HasPrefix(svgStr, "<svg ") || !strings.HasSuffix(svgStr, "</svg>") || !strings.Contains(svgStr, "<text ") {
		t.Fatalf("unexpected SVG markup: %s", svgStr)
	}

	// Grab exact answer from internal store (same package test)
	store.mu.Lock()
	answer := store.entries[view.ChallengeID].answer
	store.mu.Unlock()

	nonce := solvePoWForTest(view.PoWSeed, view.PoWDifficulty)
	if !VerifyPoW(view.PoWSeed, nonce, view.PoWDifficulty) {
		t.Fatalf("VerifyPoW returned false for solved nonce")
	}

	// Verify with whitespace around answer passes
	if err := store.Verify(view.ChallengeID, "  "+answer+" \n", nonce); err != nil {
		t.Fatalf("Verify(valid) error: %v", err)
	}

	// One-time consumption: replay must fail with 422 CHALLENGE_INVALID
	err = store.Verify(view.ChallengeID, answer, nonce)
	appErr, ok := domain.AsAppError(err)
	if !ok || appErr.Code != domain.CodeChallengeInvalid {
		t.Fatalf("replay Verify error = %v, want CHALLENGE_INVALID", err)
	}

	// Wrong answer consumes challenge immediately
	view2, err := store.Create()
	if err != nil {
		t.Fatalf("Create() #2 error: %v", err)
	}
	store.mu.Lock()
	ans2 := store.entries[view2.ChallengeID].answer
	store.mu.Unlock()
	nonce2 := solvePoWForTest(view2.PoWSeed, view2.PoWDifficulty)

	if err := store.Verify(view2.ChallengeID, "999999", nonce2); err == nil {
		t.Fatalf("expected wrong answer to fail")
	}
	if err := store.Verify(view2.ChallengeID, ans2, nonce2); err == nil {
		t.Fatalf("expected consumed challenge to fail even with right answer afterwards")
	}

	// Invalid PoW fails
	view3, err := store.Create()
	if err != nil {
		t.Fatalf("Create() #3 error: %v", err)
	}
	store.mu.Lock()
	ans3 := store.entries[view3.ChallengeID].answer
	store.mu.Unlock()
	if err := store.Verify(view3.ChallengeID, ans3, "definitely-invalid-pow-nonce-xyz"); err == nil {
		// Edge case: 1/1024 chance it matched 10 bits; verify only if VerifyPoW is false
		if !VerifyPoW(view3.PoWSeed, "definitely-invalid-pow-nonce-xyz", view3.PoWDifficulty) {
			t.Fatalf("expected invalid PoW to fail")
		}
	}

	// Expiration & Cleanup
	view4, err := store.Create()
	if err != nil {
		t.Fatalf("Create() #4 error: %v", err)
	}
	store.mu.Lock()
	ans4 := store.entries[view4.ChallengeID].answer
	store.mu.Unlock()
	clk.Advance(3*time.Minute + time.Second)
	if err := store.Verify(view4.ChallengeID, ans4, solvePoWForTest(view4.PoWSeed, view4.PoWDifficulty)); err == nil {
		t.Fatalf("expected expired challenge to fail")
	}

	_, _ = store.Create()
	clk.Advance(4 * time.Minute)
	store.Cleanup()
	if store.Len() != 0 {
		t.Errorf("after Cleanup(), Len() = %d, want 0", store.Len())
	}

	// PoW disabled (difficulty = 0)
	noPoWStore := NewChallengeStore(0, clk)
	vNoPoW, err := noPoWStore.Create()
	if err != nil {
		t.Fatalf("noPoW Create error: %v", err)
	}
	noPoWStore.mu.Lock()
	ansNoPoW := noPoWStore.entries[vNoPoW.ChallengeID].answer
	noPoWStore.mu.Unlock()
	if err := noPoWStore.Verify(vNoPoW.ChallengeID, ansNoPoW, ""); err != nil {
		t.Fatalf("Verify with PoW disabled failed: %v", err)
	}

	// Capacity bound check
	capped := NewChallengeStore(0, clk)
	capped.maxEntries = 4
	for i := 0; i < 7; i++ {
		clk.Advance(time.Millisecond)
		if _, err := capped.Create(); err != nil {
			t.Fatalf("capped Create #%d error: %v", i, err)
		}
	}
	if capped.Len() > 4 {
		t.Errorf("capped ChallengeStore Len() = %d, exceeds maxEntries 4", capped.Len())
	}
}

func TestVerifyPoWEdgeCases(t *testing.T) {
	if !VerifyPoW("seed", "", 0) {
		t.Errorf("difficulty=0 should always pass")
	}
	if VerifyPoW("", "123", 8) || VerifyPoW("seed", "", 8) {
		t.Errorf("empty seed or nonce should fail when difficulty > 0")
	}
	if VerifyPoW("seed", "123", 257) {
		t.Errorf("difficulty > 256 should fail")
	}

	// Test exact bit boundaries: 8, 12, 14
	for _, diff := range []int{1, 8, 12, 14} {
		nonce := solvePoWForTest("fixed-seed", diff)
		if !VerifyPoW("fixed-seed", nonce, diff) {
			t.Errorf("VerifyPoW failed for solved nonce at difficulty %d", diff)
		}
	}
}

func TestLoginGuardChallengeAndExponentialBackoff(t *testing.T) {
	clk := newFakeClock(2_000_000)
	guard := NewLoginGuard(clk)

	// Failures 1 & 2: no challenge, not locked
	guard.RecordFailure("Alice")
	guard.RecordFailure("alice")
	if guard.NeedsChallenge("alice") {
		t.Errorf("NeedsChallenge after 2 failures = true, want false")
	}
	if locked, _ := guard.CheckLocked("alice"); locked {
		t.Errorf("CheckLocked after 2 failures = true, want false")
	}

	// Failure 3 & 4: NeedsChallenge = true, still not locked
	guard.RecordFailure("alice")
	if !guard.NeedsChallenge("alice") {
		t.Errorf("NeedsChallenge after 3 failures = false, want true")
	}
	if locked, _ := guard.CheckLocked("alice"); locked {
		t.Errorf("CheckLocked after 3 failures = true, want false")
	}
	guard.RecordFailure("alice")
	if locked, _ := guard.CheckLocked("alice"); locked {
		t.Errorf("CheckLocked after 4 failures = true, want false")
	}

	// Failures 5..11: exponential backoff 1, 2, 4, 8, 16, 30, 30 minutes
	wantMinutes := []int{1, 2, 4, 8, 16, 30, 30}
	for idx, mins := range wantMinutes {
		guard.RecordFailure("alice")
		locked, retry := guard.CheckLocked("alice")
		wantSec := mins * 60
		if !locked || retry != wantSec {
			t.Fatalf("failure #%d: CheckLocked = (%v, %d), want (true, %d)", 5+idx, locked, retry, wantSec)
		}
		// Advance past lockout so next failure simulates retry after unlock
		clk.Advance(time.Duration(mins)*time.Minute + time.Second)
		if locked, _ := guard.CheckLocked("alice"); locked {
			t.Fatalf("failure #%d: expected unlocked after advancing %dm+1s", 5+idx, mins)
		}
		if !guard.NeedsChallenge("alice") {
			t.Fatalf("failure #%d: expected NeedsChallenge still true until success", 5+idx)
		}
	}

	// RecordSuccess clears failures and lockout
	guard.RecordFailure("alice")
	guard.RecordSuccess("ALICE")
	if guard.NeedsChallenge("alice") {
		t.Errorf("expected NeedsChallenge=false after RecordSuccess")
	}
	if locked, _ := guard.CheckLocked("alice"); locked {
		t.Errorf("expected unlocked after RecordSuccess")
	}

	// Cleanup evicts idle unlocked entries after 1 hour
	guard.RecordFailure("bob")
	if guard.Len() != 1 {
		t.Fatalf("Len() = %d, want 1", guard.Len())
	}
	clk.Advance(61 * time.Minute)
	guard.Cleanup()
	if guard.Len() != 0 {
		t.Errorf("after Cleanup(), Len() = %d, want 0", guard.Len())
	}
}
