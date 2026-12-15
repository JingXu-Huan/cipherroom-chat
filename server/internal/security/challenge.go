package security

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"chat-server/internal/domain"
)

const (
	defaultChallengeMaxEntries = 10_000
	defaultChallengeTTLMs      = int64(3 * time.Minute / time.Millisecond)
	challengeIDBytes           = 16
	powSeedBytes               = 16
)

// ChallengeView is the JSON payload returned by POST /api/v1/auth/challenge.
type ChallengeView struct {
	ChallengeID   string `json:"challenge_id"`
	SVGDataURL    string `json:"svg_data_url"`
	PoWSeed       string `json:"pow_seed"`
	PoWDifficulty int    `json:"pow_difficulty"`
	ExpiresAtMs   int64  `json:"expires_at_ms"`
}

type challengeEntry struct {
	answer        string
	powSeed       string
	powDifficulty int
	expiresAtMs   int64
}

// ChallengeStore manages one-time arithmetic SVG CAPTCHA + optional SHA-256 PoW challenges
// with bounded capacity and TTL expiration.
type ChallengeStore struct {
	mu            sync.Mutex
	clock         domain.Clock
	powDifficulty int
	maxEntries    int
	ttlMs         int64
	entries       map[string]challengeEntry
}

// NewChallengeStore creates a ChallengeStore with capacity 10,000 and 3-minute TTL.
// powDifficulty <= 0 disables PoW verification.
func NewChallengeStore(powDifficulty int, clock domain.Clock) *ChallengeStore {
	if clock == nil {
		clock = domain.SystemClock{}
	}
	if powDifficulty < 0 {
		powDifficulty = 0
	}
	return &ChallengeStore{
		clock:         clock,
		powDifficulty: powDifficulty,
		maxEntries:    defaultChallengeMaxEntries,
		ttlMs:         defaultChallengeTTLMs,
		entries:       make(map[string]challengeEntry),
	}
}

// Create generates a new one-time SVG arithmetic challenge and PoW seed.
func (s *ChallengeStore) Create() (*ChallengeView, error) {
	idRaw, err := GenerateRandomBytes(challengeIDBytes)
	if err != nil {
		return nil, err
	}
	seedRaw, err := GenerateRandomBytes(powSeedBytes)
	if err != nil {
		return nil, err
	}

	expr, answer, err := generateArithmeticExpression()
	if err != nil {
		return nil, err
	}
	svg, err := renderArithmeticSVG(expr)
	if err != nil {
		return nil, err
	}

	challengeID := hex.EncodeToString(idRaw)
	powSeed := hex.EncodeToString(seedRaw)
	svgDataURL := "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(svg))

	nowMs := s.clock.NowMs()
	expiresAtMs := nowMs + s.ttlMs

	s.mu.Lock()
	if len(s.entries) >= s.maxEntries {
		s.evictLocked(nowMs)
	}
	s.entries[challengeID] = challengeEntry{
		answer:        answer,
		powSeed:       powSeed,
		powDifficulty: s.powDifficulty,
		expiresAtMs:   expiresAtMs,
	}
	s.mu.Unlock()

	return &ChallengeView{
		ChallengeID:   challengeID,
		SVGDataURL:    svgDataURL,
		PoWSeed:       powSeed,
		PoWDifficulty: s.powDifficulty,
		ExpiresAtMs:   expiresAtMs,
	}, nil
}

// Verify consumes challengeID atomically (one-time use) and validates TTL,
// CAPTCHA answer (whitespace-trimmed, case-insensitive), and SHA-256 PoW.
func (s *ChallengeStore) Verify(challengeID, answer, powNonce string) error {
	challengeID = strings.TrimSpace(challengeID)
	if challengeID == "" {
		return domain.NewAppError(http.StatusUnprocessableEntity, domain.CodeChallengeInvalid, "人机验证挑战无效或已过期")
	}

	s.mu.Lock()
	entry, ok := s.entries[challengeID]
	if ok {
		delete(s.entries, challengeID)
	}
	s.mu.Unlock()

	if !ok {
		return domain.NewAppError(http.StatusUnprocessableEntity, domain.CodeChallengeInvalid, "人机验证挑战不存在或已使用")
	}
	if s.clock.NowMs() > entry.expiresAtMs {
		return domain.NewAppError(http.StatusUnprocessableEntity, domain.CodeChallengeInvalid, "人机验证挑战已过期，请刷新重试")
	}

	gotAnswer := strings.ToLower(strings.TrimSpace(answer))
	wantAnswer := strings.ToLower(entry.answer)
	if len(gotAnswer) == 0 || subtle.ConstantTimeCompare([]byte(gotAnswer), []byte(wantAnswer)) != 1 {
		return domain.NewAppError(http.StatusUnprocessableEntity, domain.CodeChallengeInvalid, "验证码答案错误，请刷新重试")
	}

	if entry.powDifficulty > 0 {
		if !VerifyPoW(entry.powSeed, strings.TrimSpace(powNonce), entry.powDifficulty) {
			return domain.NewAppError(http.StatusUnprocessableEntity, domain.CodeChallengeInvalid, "安全校验（PoW）未通过，请刷新重试")
		}
	}
	return nil
}

// Cleanup removes all expired challenges.
func (s *ChallengeStore) Cleanup() {
	nowMs := s.clock.NowMs()
	s.mu.Lock()
	for id, entry := range s.entries {
		if nowMs > entry.expiresAtMs {
			delete(s.entries, id)
		}
	}
	s.mu.Unlock()
}

// StartCleanup runs periodic Cleanup until ctx is canceled.
func (s *ChallengeStore) StartCleanup(ctx context.Context, interval time.Duration) {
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
				s.Cleanup()
			}
		}
	}()
}

// Len returns the current number of stored challenges.
func (s *ChallengeStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}

func (s *ChallengeStore) evictLocked(nowMs int64) {
	for id, entry := range s.entries {
		if nowMs > entry.expiresAtMs {
			delete(s.entries, id)
		}
	}
	for len(s.entries) >= s.maxEntries {
		var oldestID string
		var oldestExp int64
		first := true
		for id, entry := range s.entries {
			if first || entry.expiresAtMs < oldestExp {
				oldestID = id
				oldestExp = entry.expiresAtMs
				first = false
			}
		}
		if first {
			break
		}
		delete(s.entries, oldestID)
	}
}

// VerifyPoW checks whether SHA-256(seed + ":" + nonce) has at least `difficulty`
// leading zero bits. Returns true if difficulty <= 0.
func VerifyPoW(seed, nonce string, difficulty int) bool {
	if difficulty <= 0 {
		return true
	}
	if difficulty > 256 || seed == "" || nonce == "" {
		return false
	}
	sum := sha256.Sum256([]byte(seed + ":" + nonce))
	fullBytes := difficulty / 8
	remBits := difficulty % 8

	for i := 0; i < fullBytes; i++ {
		if sum[i] != 0 {
			return false
		}
	}
	if remBits > 0 {
		mask := byte(0xFF) << (8 - remBits)
		if sum[fullBytes]&mask != 0 {
			return false
		}
	}
	return true
}

func cryptoRandInt(maxExclusive int) (int, error) {
	if maxExclusive <= 0 {
		return 0, nil
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maxExclusive)))
	if err != nil {
		return 0, fmt.Errorf("crypto/rand int: %w", err)
	}
	return int(n.Int64()), nil
}

func generateArithmeticExpression() (expr string, answer string, err error) {
	opIdx, err := cryptoRandInt(2)
	if err != nil {
		return "", "", err
	}
	aOff, err := cryptoRandInt(40) // 10..49
	if err != nil {
		return "", "", err
	}
	bOff, err := cryptoRandInt(18) // 2..19
	if err != nil {
		return "", "", err
	}
	a := 10 + aOff
	b := 2 + bOff

	if opIdx == 0 {
		return fmt.Sprintf("%d + %d = ?", a, b), strconv.Itoa(a + b), nil
	}
	if a < b {
		a, b = b, a
	}
	return fmt.Sprintf("%d - %d = ?", a, b), strconv.Itoa(a - b), nil
}

func renderArithmeticSVG(expr string) (string, error) {
	const (
		width  = 180
		height = 56
	)

	bgColors := []string{"#f3f6fb", "#f8f5f0", "#f1f8f5", "#f6f3fa", "#fdf6f0"}
	inkColors := []string{"#1e293b", "#1d4ed8", "#0f766e", "#7c2d12", "#4c1d95", "#9f1239"}
	noiseColors := []string{"#94a3b8", "#cbd5e1", "#a5b4fc", "#99f6e4", "#fdba74", "#d8b4fe"}

	bgIdx, err := cryptoRandInt(len(bgColors))
	if err != nil {
		return "", err
	}

	var sb strings.Builder
	sb.Grow(1024)
	fmt.Fprintf(&sb, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d">`, width, height, width, height)
	fmt.Fprintf(&sb, `<rect width="%d" height="%d" rx="6" fill="%s"/>`, width, height, bgColors[bgIdx])

	// Interference curves/lines
	for i := 0; i < 5; i++ {
		x1, err := cryptoRandInt(width / 3)
		if err != nil {
			return "", err
		}
		y1, err := cryptoRandInt(height)
		if err != nil {
			return "", err
		}
		cx, err := cryptoRandInt(width)
		if err != nil {
			return "", err
		}
		cy, err := cryptoRandInt(height)
		if err != nil {
			return "", err
		}
		x2Off, err := cryptoRandInt(width / 3)
		if err != nil {
			return "", err
		}
		x2 := width - x2Off
		y2, err := cryptoRandInt(height)
		if err != nil {
			return "", err
		}
		cIdx, err := cryptoRandInt(len(noiseColors))
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&sb, `<path d="M%d %d Q%d %d %d %d" stroke="%s" stroke-width="1.3" fill="none" opacity="0.65"/>`,
			x1, y1, cx, cy, x2, y2, noiseColors[cIdx])
	}

	// Interference dots
	for i := 0; i < 14; i++ {
		cx, err := cryptoRandInt(width)
		if err != nil {
			return "", err
		}
		cy, err := cryptoRandInt(height)
		if err != nil {
			return "", err
		}
		cIdx, err := cryptoRandInt(len(noiseColors))
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&sb, `<circle cx="%d" cy="%d" r="1.4" fill="%s" opacity="0.7"/>`, cx, cy, noiseColors[cIdx])
	}

	// Characters with slight jitter, rotation, and contrasting colors
	runes := []rune(expr)
	step := (width - 24) / len(runes)
	if step < 12 {
		step = 12
	}
	for i, ch := range runes {
		if ch == ' ' {
			continue
		}
		xJitter, err := cryptoRandInt(5)
		if err != nil {
			return "", err
		}
		yJitter, err := cryptoRandInt(10)
		if err != nil {
			return "", err
		}
		rotRaw, err := cryptoRandInt(25) // -12..+12 deg
		if err != nil {
			return "", err
		}
		colorIdx, err := cryptoRandInt(len(inkColors))
		if err != nil {
			return "", err
		}
		x := 14 + i*step + xJitter - 2
		y := 34 + yJitter - 4
		rot := rotRaw - 12
		fmt.Fprintf(&sb,
			`<text x="%d" y="%d" fill="%s" font-family="monospace, sans-serif" font-size="22" font-weight="700" transform="rotate(%d %d %d)">%s</text>`,
			x, y, inkColors[colorIdx], rot, x, y, string(ch),
		)
	}

	sb.WriteString(`</svg>`)
	return sb.String(), nil
}
