package httpapi_test

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/hkdf"

	"chat-server/internal/cache"
	"chat-server/internal/config"
	"chat-server/internal/db"
	"chat-server/internal/domain"
	"chat-server/internal/httpapi"
	"chat-server/internal/repo"
	"chat-server/internal/security"
	"chat-server/internal/service"
	"chat-server/internal/ws"
)

// fakeClock is a deterministic thread-safe clock for testing time-sensitive windows (recall, lockout, expiry).
type fakeClock struct {
	mu  sync.Mutex
	now int64
}

func newFakeClock(startMs int64) *fakeClock {
	return &fakeClock{now: startMs}
}

func (c *fakeClock) NowMs() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now += d.Milliseconds()
	c.mu.Unlock()
}

type testEnv struct {
	t      *testing.T
	store  *db.Store
	repo   *repo.Repository
	app    *service.App
	clock  *fakeClock
	server *httptest.Server
}

type envOpts struct {
	powDifficulty int
	rateMult      int
}

func newTestEnv(t *testing.T, opts envOpts) *testEnv {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	clk := newFakeClock(1765690000000)
	cfg := &config.Config{
		ListenAddr:     "127.0.0.1:0",
		DBPath:         dbPath,
		ServerPepper:   []byte("test-server-pepper-32-bytes-minimum-value"),
		CookieSecure:   false,
		AllowedOrigins: []string{"http://localhost:5173", "http://127.0.0.1:8080"},
		EnablePoW:      opts.powDifficulty > 0,
		PoWDifficulty:  opts.powDifficulty,
		SessionTTLDays: 7,
		SessionMaxDays: 30,
	}

	r := repo.New(store)
	app := service.NewApp(service.Deps{
		Repo:         r,
		Cfg:          cfg,
		Clock:        clk,
		Limiter:      security.NewRateLimiter(clk),
		Challenges:   security.NewChallengeStore(cfg.EffectivePoWDifficulty(), clk),
		LoginGuard:   security.NewLoginGuard(clk),
		Sessions:     cache.NewSessionCache(),
		BannedUsers:  cache.NewBannedUserCache(),
		BannedGroups: cache.NewBannedGroupCache(),
		Tickets:      cache.NewTicketStore(clk),
		Hub:          ws.NewHub(clk),
		RateLimit: service.RateLimitConfig{
			Multiplier: opts.rateMult,
		},
	})
	if err := app.BootstrapCaches(context.Background()); err != nil {
		t.Fatalf("BootstrapCaches: %v", err)
	}

	ts := httptest.NewServer(httpapi.NewRouter(app))
	t.Cleanup(func() {
		app.Hub.CloseAll()
		ts.Close()
	})

	return &testEnv{
		t:      t,
		store:  store,
		repo:   r,
		app:    app,
		clock:  clk,
		server: ts,
	}
}

type apiClient struct {
	t       *testing.T
	baseURL string
	http    *http.Client
	userID  string

	// Client-side E2EE key material
	signPub  ed25519.PublicKey
	signPriv ed25519.PrivateKey
	dhPriv   *ecdh.PrivateKey
	dhPub    []byte
	keyVer   int
}

func (e *testEnv) newClient() *apiClient {
	jar, _ := cookiejar.New(nil)
	return &apiClient{
		t:       e.t,
		baseURL: e.server.URL,
		http:    &http.Client{Jar: jar, Timeout: 15 * time.Second},
	}
}

type apiEnvelope struct {
	Data  json.RawMessage `json:"data"`
	Error *struct {
		Code    string         `json:"code"`
		Message string         `json:"message"`
		Details map[string]any `json:"details"`
	} `json:"error"`
}

func (c *apiClient) do(method, path string, body any, headers map[string]string) (int, apiEnvelope, *http.Response) {
	c.t.Helper()
	var bodyReader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			c.t.Fatalf("marshal request body: %v", err)
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.baseURL+path, bodyReader)
	if err != nil {
		c.t.Fatalf("NewRequest: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions {
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
	}
	for k, v := range headers {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}

	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatalf("http %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		c.t.Fatalf("read response body: %v", err)
	}
	var env apiEnvelope
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &env)
	}
	return resp.StatusCode, env, resp
}

type challengeResp struct {
	ChallengeID   string `json:"challenge_id"`
	SVGDataURL    string `json:"svg_data_url"`
	PoWSeed       string `json:"pow_seed"`
	PoWDifficulty int    `json:"pow_difficulty"`
	ExpiresAtMs   int64  `json:"expires_at_ms"`
}

var svgTextTagRe = regexp.MustCompile(`<text[^>]*>([^<]+)</text>`)

// solveChallenge fetches a real challenge from POST /api/v1/auth/challenge, parses the SVG
// arithmetic expression, and mines a valid SHA-256 PoW nonce when pow_difficulty > 0.
func (c *apiClient) solveChallenge() (challengeID, answer, powNonce string) {
	c.t.Helper()
	status, env, _ := c.do(http.MethodPost, "/api/v1/auth/challenge", map[string]any{}, nil)
	if status != http.StatusOK {
		c.t.Fatalf("POST /auth/challenge status=%d err=%+v", status, env.Error)
	}
	var ch challengeResp
	if err := json.Unmarshal(env.Data, &ch); err != nil {
		c.t.Fatalf("unmarshal challenge: %v", err)
	}
	const prefix = "data:image/svg+xml;base64,"
	if !strings.HasPrefix(ch.SVGDataURL, prefix) {
		c.t.Fatalf("unexpected svg_data_url prefix: %s", ch.SVGDataURL)
	}
	svgBytes, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(ch.SVGDataURL, prefix))
	if err != nil {
		c.t.Fatalf("decode svg: %v", err)
	}
	matches := svgTextTagRe.FindAllSubmatch(svgBytes, -1)
	var exprBuilder strings.Builder
	for _, m := range matches {
		exprBuilder.Write(m[1])
	}
	expr := strings.TrimSuffix(exprBuilder.String(), "=?")
	var ans int
	if idx := strings.IndexByte(expr, '+'); idx > 0 {
		a, _ := strconv.Atoi(expr[:idx])
		b, _ := strconv.Atoi(expr[idx+1:])
		ans = a + b
	} else if idx := strings.IndexByte(expr, '-'); idx > 0 {
		a, _ := strconv.Atoi(expr[:idx])
		b, _ := strconv.Atoi(expr[idx+1:])
		ans = a - b
	} else {
		c.t.Fatalf("failed to parse arithmetic expression from SVG: %q", expr)
	}

	nonce := ""
	if ch.PoWDifficulty > 0 {
		for i := 0; i < 5_000_000; i++ {
			cand := strconv.Itoa(i)
			if security.VerifyPoW(ch.PoWSeed, cand, ch.PoWDifficulty) {
				nonce = cand
				break
			}
		}
		if nonce == "" {
			c.t.Fatalf("failed to solve PoW difficulty %d", ch.PoWDifficulty)
		}
	}
	return ch.ChallengeID, strconv.Itoa(ans), nonce
}

func (c *apiClient) registerAndInitKeys(username, displayName, password string) string {
	c.t.Helper()
	chID, ans, nonce := c.solveChallenge()
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	verifier := security.DeriveClientAuthVerifierForCLI(password, salt)

	status, env, _ := c.do(http.MethodPost, "/api/v1/auth/register", map[string]any{
		"username":          username,
		"display_name":      displayName,
		"auth_salt_b64":     base64.StdEncoding.EncodeToString(salt),
		"auth_verifier_b64": base64.StdEncoding.EncodeToString(verifier),
		"challenge_id":      chID,
		"captcha_answer":    ans,
		"pow_nonce":         nonce,
		"website":           "",
	}, nil)
	if status != http.StatusCreated {
		c.t.Fatalf("register %s failed: status=%d err=%+v", username, status, env.Error)
	}
	var res struct {
		User domain.UserDTO `json:"user"`
	}
	if err := json.Unmarshal(env.Data, &res); err != nil {
		c.t.Fatalf("unmarshal register user: %v", err)
	}
	c.userID = res.User.ID

	c.bootstrapKeys(1)
	return c.userID
}

func (c *apiClient) generateKeyPair() {
	c.t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		c.t.Fatalf("ed25519 generate: %v", err)
	}
	dhPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		c.t.Fatalf("x25519 generate: %v", err)
	}
	c.signPub = pub
	c.signPriv = priv
	c.dhPriv = dhPriv
	c.dhPub = dhPriv.PublicKey().Bytes()
}

func (c *apiClient) signKeyBinding(keyVer int) []byte {
	prefix := "chat-ik-dh-v1:" + c.userID + ":" + strconv.Itoa(keyVer) + ":"
	msg := append([]byte(prefix), c.dhPub...)
	return ed25519.Sign(c.signPriv, msg)
}

func (c *apiClient) bootstrapKeys(keyVer int) {
	c.t.Helper()
	c.generateKeyPair()
	sig := c.signKeyBinding(keyVer)
	c.keyVer = keyVer

	blob := []byte("encrypted-private-key-backup-ciphertext-sample")
	nonce := make([]byte, 12)
	salt := make([]byte, 32)
	_, _ = rand.Read(nonce)
	_, _ = rand.Read(salt)

	status, env, _ := c.do(http.MethodPut, "/api/v1/keys/bootstrap", map[string]any{
		"identity_sign_pub_b64": base64.StdEncoding.EncodeToString(c.signPub),
		"identity_dh_pub_b64":   base64.StdEncoding.EncodeToString(c.dhPub),
		"dh_pub_signature_b64":  base64.StdEncoding.EncodeToString(sig),
		"key_version":           keyVer,
		"backup": map[string]any{
			"encrypted_blob_b64": base64.StdEncoding.EncodeToString(blob),
			"cipher_nonce_b64":   base64.StdEncoding.EncodeToString(nonce),
			"kdf_alg":            "argon2id",
			"kdf_salt_b64":       base64.StdEncoding.EncodeToString(salt),
			"kdf_params":         map[string]any{"m": 65536, "t": 3, "p": 1},
		},
	}, nil)
	if status != http.StatusOK {
		c.t.Fatalf("bootstrapKeys failed: status=%d err=%+v", status, env.Error)
	}
}

func (c *apiClient) loginWithPassword(username, password string, withChallenge bool) (int, apiEnvelope) {
	c.t.Helper()
	st, pEnv, _ := c.do(http.MethodPost, "/api/v1/auth/params", map[string]any{"username": username}, nil)
	if st != http.StatusOK {
		c.t.Fatalf("auth/params status=%d err=%+v", st, pEnv.Error)
	}
	var params service.AuthParamsResult
	_ = json.Unmarshal(pEnv.Data, &params)
	salt, _ := base64.StdEncoding.DecodeString(params.AuthSaltB64)
	verifier := security.DeriveClientAuthVerifierForCLI(password, salt)

	payload := map[string]any{
		"username":          username,
		"auth_verifier_b64": base64.StdEncoding.EncodeToString(verifier),
	}
	if withChallenge {
		chID, ans, nonce := c.solveChallenge()
		payload["challenge_id"] = chID
		payload["captcha_answer"] = ans
		payload["pow_nonce"] = nonce
	}
	status, env, _ := c.do(http.MethodPost, "/api/v1/auth/login", payload, nil)
	if status == http.StatusOK {
		var res struct {
			User domain.UserDTO `json:"user"`
		}
		_ = json.Unmarshal(env.Data, &res)
		c.userID = res.User.ID
	}
	return status, env
}

func (c *apiClient) connectWS() *websocket.Conn {
	c.t.Helper()
	status, env, _ := c.do(http.MethodPost, "/api/v1/ws/ticket", map[string]any{}, nil)
	if status != http.StatusOK {
		c.t.Fatalf("POST /ws/ticket status=%d err=%+v", status, env.Error)
	}
	var tk service.WSTicketResult
	_ = json.Unmarshal(env.Data, &tk)

	wsURL := strings.Replace(c.baseURL, "http://", "ws://", 1) + "/api/v1/ws?ticket=" + tk.Ticket
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		c.t.Fatalf("websocket.Dial: %v", err)
	}
	c.t.Cleanup(func() { _ = conn.CloseNow() })
	return conn
}

type wsReceivedFrame struct {
	Type    string          `json:"type"`
	Ts      int64           `json:"ts"`
	Payload json.RawMessage `json:"payload"`
}

func readWSFrame(t *testing.T, conn *websocket.Conn, wantType string, timeout time.Duration) wsReceivedFrame {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithDeadline(context.Background(), deadline)
		_, data, err := conn.Read(ctx)
		cancel()
		if err != nil {
			t.Fatalf("read WS waiting for %q failed: %v", wantType, err)
		}
		var f wsReceivedFrame
		if err := json.Unmarshal(data, &f); err != nil {
			t.Fatalf("unmarshal ws frame: %v", err)
		}
		if wantType == "" || f.Type == wantType {
			return f
		}
	}
	t.Fatalf("timed out waiting for WS frame type %q", wantType)
	return wsReceivedFrame{}
}

// DM E2EE helper following docs/api-contract.md section 2.4 exactly.
func encryptDM(sender *apiClient, peerID string, peerDHPub []byte, peerKeyVer int, convID, clientMsgID, bodyText string) (ct, nonce, salt []byte) {
	sender.t.Helper()
	peerKey, err := ecdh.X25519().NewPublicKey(peerDHPub)
	if err != nil {
		sender.t.Fatalf("peer x25519 pub: %v", err)
	}
	shared, err := sender.dhPriv.ECDH(peerKey)
	if err != nil {
		sender.t.Fatalf("ecdh: %v", err)
	}
	lowID, highID := sender.userID, peerID
	lowVer, highVer := sender.keyVer, peerKeyVer
	if peerID < sender.userID {
		lowID, highID = peerID, sender.userID
		lowVer, highVer = peerKeyVer, sender.keyVer
	}
	pairInfo := fmt.Sprintf("%s:%s:v%d:%d", lowID, highID, lowVer, highVer)
	rootKey := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, shared, []byte("chat-dm-root-v1"), []byte(pairInfo)), rootKey); err != nil {
		sender.t.Fatalf("hkdf root: %v", err)
	}

	salt = make([]byte, 32)
	nonce = make([]byte, 12)
	_, _ = rand.Read(salt)
	_, _ = rand.Read(nonce)

	msgKey := make([]byte, 32)
	msgInfo := fmt.Sprintf("chat-dm-msg-v1:%s:%s", convID, clientMsgID)
	if _, err := io.ReadFull(hkdf.New(sha256.New, rootKey, salt, []byte(msgInfo)), msgKey); err != nil {
		sender.t.Fatalf("hkdf msg: %v", err)
	}

	block, _ := aes.NewCipher(msgKey)
	gcm, _ := cipher.NewGCM(block)
	aad := []byte(fmt.Sprintf("dm:v1:%s:%s:%s:%d:%d", convID, sender.userID, clientMsgID, sender.keyVer, peerKeyVer))
	pt, _ := json.Marshal(map[string]any{"v": 1, "type": "text", "body": bodyText})
	ct = gcm.Seal(nil, nonce, pt, aad)
	return ct, nonce, salt
}

func decryptDM(receiver *apiClient, senderID string, senderDHPub []byte, msg domain.MessageDTO) string {
	receiver.t.Helper()
	senderKey, err := ecdh.X25519().NewPublicKey(senderDHPub)
	if err != nil {
		receiver.t.Fatalf("sender x25519 pub: %v", err)
	}
	shared, err := receiver.dhPriv.ECDH(senderKey)
	if err != nil {
		receiver.t.Fatalf("ecdh: %v", err)
	}
	lowID, highID := senderID, receiver.userID
	lowVer, highVer := msg.KeyMeta.SenderKeyVersion, msg.KeyMeta.PeerKeyVersion
	if receiver.userID < senderID {
		lowID, highID = receiver.userID, senderID
		lowVer, highVer = msg.KeyMeta.PeerKeyVersion, msg.KeyMeta.SenderKeyVersion
	}
	pairInfo := fmt.Sprintf("%s:%s:v%d:%d", lowID, highID, lowVer, highVer)
	rootKey := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, shared, []byte("chat-dm-root-v1"), []byte(pairInfo)), rootKey); err != nil {
		receiver.t.Fatalf("hkdf root: %v", err)
	}

	ct, _ := base64.StdEncoding.DecodeString(*msg.CiphertextB64)
	nonce, _ := base64.StdEncoding.DecodeString(*msg.NonceB64)
	salt, _ := base64.StdEncoding.DecodeString(*msg.MsgSaltB64)

	msgKey := make([]byte, 32)
	msgInfo := fmt.Sprintf("chat-dm-msg-v1:%s:%s", msg.ConversationID, msg.ClientMsgID)
	if _, err := io.ReadFull(hkdf.New(sha256.New, rootKey, salt, []byte(msgInfo)), msgKey); err != nil {
		receiver.t.Fatalf("hkdf msg: %v", err)
	}
	block, _ := aes.NewCipher(msgKey)
	gcm, _ := cipher.NewGCM(block)
	aad := []byte(fmt.Sprintf("dm:v1:%s:%s:%s:%d:%d", msg.ConversationID, msg.SenderID, msg.ClientMsgID, msg.KeyMeta.SenderKeyVersion, msg.KeyMeta.PeerKeyVersion))
	pt, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		receiver.t.Fatalf("decrypt DM failed: %v", err)
	}
	var payload struct {
		Body string `json:"body"`
	}
	if err := json.Unmarshal(pt, &payload); err != nil {
		receiver.t.Fatalf("unmarshal plaintext: %v", err)
	}
	return payload.Body
}

func makeGroupEnvelopes(memberIDs []string) []map[string]any {
	envs := make([]map[string]any, 0, len(memberIDs))
	for _, uid := range memberIDs {
		eph := make([]byte, 32)
		nonce := make([]byte, 12)
		sig := make([]byte, 64)
		encGK := make([]byte, 48)
		_, _ = rand.Read(eph)
		_, _ = rand.Read(nonce)
		_, _ = rand.Read(sig)
		_, _ = rand.Read(encGK)
		envs = append(envs, map[string]any{
			"recipient_user_id":       uid,
			"recipient_key_version":   1,
			"ephemeral_pub_b64":       base64.StdEncoding.EncodeToString(eph),
			"encrypted_group_key_b64": base64.StdEncoding.EncodeToString(encGK),
			"nonce_b64":               base64.StdEncoding.EncodeToString(nonce),
			"signature_b64":           base64.StdEncoding.EncodeToString(sig),
		})
	}
	return envs
}

// T1: Authentication, CSRF/Origin guards, anti-scraping challenge + PoW, anti-enumeration fake salt,
// 3-failure challenge trigger, 5-failure exponential backoff lockout, and successful recovery login.
func TestT1_AuthAntiScrapingAndLockout(t *testing.T) {
	env := newTestEnv(t, envOpts{powDifficulty: 8, rateMult: 1})
	c := env.newClient()

	// CSRF guard: missing X-Requested-With header on POST must return 403 FORBIDDEN.
	st, resp, _ := c.do(http.MethodPost, "/api/v1/auth/challenge", map[string]any{}, map[string]string{
		"X-Requested-With": "",
	})
	if st != http.StatusForbidden || resp.Error == nil || resp.Error.Code != domain.CodeForbidden {
		t.Fatalf("expected 403 FORBIDDEN without CSRF header, got status=%d err=%+v", st, resp.Error)
	}

	// Origin allowlist guard: untrusted Origin must return 403 FORBIDDEN.
	st, resp, _ = c.do(http.MethodPost, "/api/v1/auth/challenge", map[string]any{}, map[string]string{
		"Origin": "https://evil.example.com",
	})
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted Origin, got %d", st)
	}

	// Unmatched /api/* path must return JSON 404 NOT_FOUND, never SPA HTML.
	st, resp, _ = c.do(http.MethodGet, "/api/v1/does-not-exist", nil, nil)
	if st != http.StatusNotFound || resp.Error == nil || resp.Error.Code != domain.CodeNotFound {
		t.Fatalf("expected JSON 404 NOT_FOUND for unknown API route, got status=%d err=%+v", st, resp.Error)
	}

	// Register without challenge must be rejected with 422 CHALLENGE_REQUIRED.
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	verifier := security.DeriveClientAuthVerifierForCLI("StrongPass123!", salt)
	st, resp, _ = c.do(http.MethodPost, "/api/v1/auth/register", map[string]any{
		"username":          "alice_t1",
		"display_name":      "Alice T1",
		"auth_salt_b64":     base64.StdEncoding.EncodeToString(salt),
		"auth_verifier_b64": base64.StdEncoding.EncodeToString(verifier),
	}, nil)
	if st != http.StatusUnprocessableEntity || resp.Error == nil || resp.Error.Code != domain.CodeChallengeRequired {
		t.Fatalf("expected 422 CHALLENGE_REQUIRED, got status=%d err=%+v", st, resp.Error)
	}

	// Honeypot non-empty must be silently rate-limited (429).
	st, resp, _ = c.do(http.MethodPost, "/api/v1/auth/register", map[string]any{
		"username":          "bot_user",
		"display_name":      "Bot",
		"auth_salt_b64":     base64.StdEncoding.EncodeToString(salt),
		"auth_verifier_b64": base64.StdEncoding.EncodeToString(verifier),
		"website":           "https://spam.example",
	}, nil)
	if st != http.StatusTooManyRequests || resp.Error == nil || resp.Error.Code != domain.CodeRateLimited {
		t.Fatalf("expected 429 RATE_LIMITED for honeypot, got status=%d err=%+v", st, resp.Error)
	}

	// Obtain real SVG CAPTCHA + PoW challenge and register successfully.
	chID, ans, nonce := c.solveChallenge()
	st, resp, _ = c.do(http.MethodPost, "/api/v1/auth/register", map[string]any{
		"username":          "Alice_T1",
		"display_name":      "Alice T1",
		"auth_salt_b64":     base64.StdEncoding.EncodeToString(salt),
		"auth_verifier_b64": base64.StdEncoding.EncodeToString(verifier),
		"challenge_id":      chID,
		"captcha_answer":    ans,
		"pow_nonce":         nonce,
	}, nil)
	if st != http.StatusCreated {
		t.Fatalf("expected 201 Created, got status=%d err=%+v", st, resp.Error)
	}

	// Case-insensitive duplicate username must return 409 DUPLICATE_USERNAME.
	chID2, ans2, nonce2 := c.solveChallenge()
	st, resp, _ = c.do(http.MethodPost, "/api/v1/auth/register", map[string]any{
		"username":          "alice_t1",
		"display_name":      "Dup Alice",
		"auth_salt_b64":     base64.StdEncoding.EncodeToString(salt),
		"auth_verifier_b64": base64.StdEncoding.EncodeToString(verifier),
		"challenge_id":      chID2,
		"captcha_answer":    ans2,
		"pow_nonce":         nonce2,
	}, nil)
	if st != http.StatusConflict || resp.Error == nil || resp.Error.Code != domain.CodeDuplicateUsername {
		t.Fatalf("expected 409 DUPLICATE_USERNAME, got status=%d err=%+v", st, resp.Error)
	}

	// Anti-enumeration: non-existent username returns deterministic 16B fake salt across calls.
	st1, e1, _ := c.do(http.MethodPost, "/api/v1/auth/params", map[string]any{"username": "ghost_nobody_99"}, nil)
	st2, e2, _ := c.do(http.MethodPost, "/api/v1/auth/params", map[string]any{"username": "GHOST_NOBODY_99"}, nil)
	if st1 != http.StatusOK || st2 != http.StatusOK {
		t.Fatalf("expected 200 for fake auth/params, got %d / %d", st1, st2)
	}
	var p1, p2 service.AuthParamsResult
	_ = json.Unmarshal(e1.Data, &p1)
	_ = json.Unmarshal(e2.Data, &p2)
	if p1.AuthSaltB64 == "" || p1.AuthSaltB64 != p2.AuthSaltB64 {
		t.Fatalf("fake salt should be deterministic and case-insensitive: %q vs %q", p1.AuthSaltB64, p2.AuthSaltB64)
	}
	rawFakeSalt, err := base64.StdEncoding.DecodeString(p1.AuthSaltB64)
	if err != nil || len(rawFakeSalt) != 16 {
		t.Fatalf("expected 16B fake salt, got len=%d err=%v", len(rawFakeSalt), err)
	}

	// Logout and verify /auth/me returns 401.
	st, _, _ = c.do(http.MethodPost, "/api/v1/auth/logout", map[string]any{}, nil)
	if st != http.StatusOK {
		t.Fatalf("logout failed: %d", st)
	}
	st, _, _ = c.do(http.MethodGet, "/api/v1/auth/me", nil, nil)
	if st != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", st)
	}

	// 3 wrong-password attempts trigger challenge_required on /auth/params and 422 CHALLENGE_REQUIRED on login.
	for i := 1; i <= 3; i++ {
		st, envResp := c.loginWithPassword("alice_t1", "WrongPass999!", false)
		if st != http.StatusUnauthorized || envResp.Error == nil || envResp.Error.Code != domain.CodeInvalidCredentials {
			t.Fatalf("attempt %d: expected 401 INVALID_CREDENTIALS, got status=%d err=%+v", i, st, envResp.Error)
		}
	}
	st, pEnv, _ := c.do(http.MethodPost, "/api/v1/auth/params", map[string]any{"username": "alice_t1"}, nil)
	if st != http.StatusOK {
		t.Fatalf("params status=%d", st)
	}
	var afterThree service.AuthParamsResult
	_ = json.Unmarshal(pEnv.Data, &afterThree)
	if !afterThree.ChallengeRequired {
		t.Fatalf("expected challenge_required=true after 3 failures")
	}

	// 4th attempt without challenge must be rejected with 422 CHALLENGE_REQUIRED.
	st, envResp := c.loginWithPassword("alice_t1", "StrongPass123!", false)
	if st != http.StatusUnprocessableEntity || envResp.Error == nil || envResp.Error.Code != domain.CodeChallengeRequired {
		t.Fatalf("expected 422 CHALLENGE_REQUIRED after 3 failures, got status=%d err=%+v", st, envResp.Error)
	}

	// Failures 4 and 5 (with valid challenges) trigger exponential backoff lockout (1 minute).
	for i := 4; i <= 5; i++ {
		st, envResp = c.loginWithPassword("alice_t1", "WrongPass999!", true)
		if st != http.StatusUnauthorized || envResp.Error == nil || envResp.Error.Code != domain.CodeInvalidCredentials {
			t.Fatalf("attempt %d: expected 401 INVALID_CREDENTIALS, got status=%d err=%+v", i, st, envResp.Error)
		}
	}

	// Next login attempt immediately after 5th failure must be locked out (429 RATE_LIMITED, locked=true).
	st, envResp = c.loginWithPassword("alice_t1", "StrongPass123!", true)
	if st != http.StatusTooManyRequests || envResp.Error == nil || envResp.Error.Code != domain.CodeRateLimited {
		t.Fatalf("expected 429 lockout after 5 failures, got status=%d err=%+v", st, envResp.Error)
	}
	if locked, _ := envResp.Error.Details["locked"].(bool); !locked {
		t.Fatalf("expected details.locked=true, got %+v", envResp.Error.Details)
	}

	// Advance FakeClock by 61 seconds to expire the 1-minute lockout (and refill 1-minute rate buckets).
	env.clock.Advance(61 * time.Second)

	// Login with valid challenge + correct password now succeeds!
	st, envResp = c.loginWithPassword("alice_t1", "StrongPass123!", true)
	if st != http.StatusOK {
		t.Fatalf("expected 200 OK after lockout expiry, got status=%d err=%+v", st, envResp.Error)
	}

	// /auth/me confirms authenticated session.
	st, meEnv, _ := c.do(http.MethodGet, "/api/v1/auth/me", nil, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /auth/me failed: status=%d err=%+v", st, meEnv.Error)
	}
}

// T2: E2EE key bootstrap signature verification, friend flow, DM ciphertext-only persistence,
// type & size validation, live WS delivery + read.ack/read.receipt, and 2-minute recall boundaries (119s vs 121s).
func TestT2_KeysDirectE2EEReadAndRecallBoundaries(t *testing.T) {
	env := newTestEnv(t, envOpts{powDifficulty: 0, rateMult: 100})
	alice := env.newClient()
	bob := env.newClient()

	// Register Alice without initializing keys first to verify KEY_NOT_INITIALIZED & tampered signature rejection.
	chID, ans, nonce := alice.solveChallenge()
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	ver := security.DeriveClientAuthVerifierForCLI("AlicePass123!", salt)
	st, regEnv, _ := alice.do(http.MethodPost, "/api/v1/auth/register", map[string]any{
		"username":          "alice_t2",
		"display_name":      "Alice",
		"auth_salt_b64":     base64.StdEncoding.EncodeToString(salt),
		"auth_verifier_b64": base64.StdEncoding.EncodeToString(ver),
		"challenge_id":      chID,
		"captcha_answer":    ans,
		"pow_nonce":         nonce,
	}, nil)
	if st != http.StatusCreated {
		t.Fatalf("register alice: %d %+v", st, regEnv.Error)
	}
	var regRes struct {
		User domain.UserDTO `json:"user"`
	}
	_ = json.Unmarshal(regEnv.Data, &regRes)
	alice.userID = regRes.User.ID

	// Uninitialized user attempting friend lookup must get 403 KEY_NOT_INITIALIZED.
	st, errEnv, _ := alice.do(http.MethodGet, "/api/v1/users/lookup?username=alice_t2", nil, nil)
	if st != http.StatusForbidden || errEnv.Error == nil || errEnv.Error.Code != domain.CodeKeyNotInitialized {
		t.Fatalf("expected 403 KEY_NOT_INITIALIZED, got status=%d err=%+v", st, errEnv.Error)
	}

	// Bootstrap with tampered Ed25519 signature must be rejected (400 INVALID_ARGUMENT).
	alice.generateKeyPair()
	badSig := alice.signKeyBinding(1)
	badSig[0] ^= 0xFF
	dummyNonce := make([]byte, 12)
	dummySalt := make([]byte, 32)
	_, _ = rand.Read(dummyNonce)
	_, _ = rand.Read(dummySalt)
	st, errEnv, _ = alice.do(http.MethodPut, "/api/v1/keys/bootstrap", map[string]any{
		"identity_sign_pub_b64": base64.StdEncoding.EncodeToString(alice.signPub),
		"identity_dh_pub_b64":   base64.StdEncoding.EncodeToString(alice.dhPub),
		"dh_pub_signature_b64":  base64.StdEncoding.EncodeToString(badSig),
		"key_version":           1,
		"backup": map[string]any{
			"encrypted_blob_b64": base64.StdEncoding.EncodeToString([]byte("backup-blob")),
			"cipher_nonce_b64":   base64.StdEncoding.EncodeToString(dummyNonce),
			"kdf_alg":            "argon2id",
			"kdf_salt_b64":       base64.StdEncoding.EncodeToString(dummySalt),
			"kdf_params":         map[string]any{"m": 65536, "t": 3, "p": 1},
		},
	}, nil)
	if st != http.StatusBadRequest || errEnv.Error == nil || errEnv.Error.Code != domain.CodeInvalidArgument {
		t.Fatalf("expected 400 INVALID_ARGUMENT for tampered signature, got status=%d err=%+v", st, errEnv.Error)
	}

	// Valid bootstrap for Alice and full register+bootstrap for Bob.
	alice.bootstrapKeys(1)
	bob.registerAndInitKeys("bob_t2", "Bob", "BobPass123!")

	// Verify backup retrieval and backup-only update.
	st, bkEnv, _ := alice.do(http.MethodGet, "/api/v1/keys/backup", nil, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /keys/backup status=%d err=%+v", st, bkEnv.Error)
	}
	var bkDTO domain.KeyBackupDTO
	_ = json.Unmarshal(bkEnv.Data, &bkDTO)
	if bkDTO.KeyVersion != 1 || bkDTO.KdfAlg != "argon2id" {
		t.Fatalf("unexpected backup DTO: %+v", bkDTO)
	}

	// Batch key bundle query returns both users.
	st, bundleEnv, _ := alice.do(http.MethodPost, "/api/v1/keys/bundles/batch", map[string]any{
		"user_ids": []string{alice.userID, bob.userID},
	}, nil)
	if st != http.StatusOK {
		t.Fatalf("batch bundles status=%d err=%+v", st, bundleEnv.Error)
	}
	var bundlesRes struct {
		Bundles []domain.KeyBundleDTO `json:"bundles"`
	}
	_ = json.Unmarshal(bundleEnv.Data, &bundlesRes)
	if len(bundlesRes.Bundles) != 2 {
		t.Fatalf("expected 2 key bundles, got %d", len(bundlesRes.Bundles))
	}

	// Connect both Alice and Bob to live WebSocket.
	aliceWS := alice.connectWS()
	bobWS := bob.connectWS()

	// Alice looks up Bob by exact username and sends friend request.
	st, lookEnv, _ := alice.do(http.MethodGet, "/api/v1/users/lookup?username=bob_t2", nil, nil)
	if st != http.StatusOK {
		t.Fatalf("lookup bob status=%d err=%+v", st, lookEnv.Error)
	}
	st, frEnv, _ := alice.do(http.MethodPost, "/api/v1/friends/requests", map[string]any{
		"to_user_id": bob.userID,
		"note":       "Hi Bob!",
	}, nil)
	if st != http.StatusCreated {
		t.Fatalf("send friend request status=%d err=%+v", st, frEnv.Error)
	}
	var frRes struct {
		Request domain.FriendRequest `json:"request"`
	}
	_ = json.Unmarshal(frEnv.Data, &frRes)

	// Bob receives real-time friend.request frame.
	_ = readWSFrame(t, bobWS, "friend.request", 3*time.Second)

	// Bob accepts friend request -> direct conversation created, both receive friend.accepted.
	st, accEnv, _ := bob.do(http.MethodPost, "/api/v1/friends/requests/"+frRes.Request.ID+"/respond", map[string]any{
		"action": "accept",
	}, nil)
	if st != http.StatusOK {
		t.Fatalf("accept friend request status=%d err=%+v", st, accEnv.Error)
	}
	var accRes struct {
		ConversationID string `json:"conversation_id"`
	}
	_ = json.Unmarshal(accEnv.Data, &accRes)
	if accRes.ConversationID == "" {
		t.Fatalf("expected non-empty direct conversation_id")
	}
	_ = readWSFrame(t, aliceWS, "friend.accepted", 3*time.Second)
	_ = readWSFrame(t, bobWS, "friend.accepted", 3*time.Second)

	// Reject unsupported msg_type (e.g. image/video).
	ct1, nonce1, salt1 := encryptDM(alice, bob.userID, bob.dhPub, bob.keyVer, accRes.ConversationID, "bad-type-1", "nope")
	st, errEnv, _ = alice.do(http.MethodPost, "/api/v1/conversations/"+accRes.ConversationID+"/messages", map[string]any{
		"client_msg_id":  "bad-type-1",
		"msg_type":       "image",
		"key_epoch":      0,
		"key_meta":       map[string]any{"sender_key_version": 1, "peer_key_version": 1},
		"ciphertext_b64": base64.StdEncoding.EncodeToString(ct1),
		"nonce_b64":      base64.StdEncoding.EncodeToString(nonce1),
		"msg_salt_b64":   base64.StdEncoding.EncodeToString(salt1),
	}, nil)
	if st != http.StatusBadRequest || errEnv.Error == nil || errEnv.Error.Code != domain.CodeUnsupportedMsgType {
		t.Fatalf("expected 400 UNSUPPORTED_MSG_TYPE, got status=%d err=%+v", st, errEnv.Error)
	}

	// Reject ciphertext exceeding 24KB (24576 bytes).
	oversized := make([]byte, domain.MaxCiphertextBytes+1)
	_, _ = rand.Read(oversized)
	st, errEnv, _ = alice.do(http.MethodPost, "/api/v1/conversations/"+accRes.ConversationID+"/messages", map[string]any{
		"client_msg_id":  "too-big-1",
		"msg_type":       "text",
		"key_epoch":      0,
		"key_meta":       map[string]any{"sender_key_version": 1, "peer_key_version": 1},
		"ciphertext_b64": base64.StdEncoding.EncodeToString(oversized),
		"nonce_b64":      base64.StdEncoding.EncodeToString(nonce1),
		"msg_salt_b64":   base64.StdEncoding.EncodeToString(salt1),
	}, nil)
	if st != http.StatusBadRequest || errEnv.Error == nil || errEnv.Error.Code != domain.CodeMessageTooLarge {
		t.Fatalf("expected 400 MESSAGE_TOO_LARGE, got status=%d err=%+v", st, errEnv.Error)
	}

	// Alice encrypts and sends a real E2EE text + Emoji message.
	secretPlaintext := "下午三点开会，记得准时到 🚀👍 SECRET_PLAINTEXT_MARKER"
	ct, n1, s1 := encryptDM(alice, bob.userID, bob.dhPub, bob.keyVer, accRes.ConversationID, "dm-msg-1", secretPlaintext)
	st, msgEnv, _ := alice.do(http.MethodPost, "/api/v1/conversations/"+accRes.ConversationID+"/messages", map[string]any{
		"client_msg_id":  "dm-msg-1",
		"msg_type":       "text",
		"key_epoch":      0,
		"key_meta":       map[string]any{"sender_key_version": 1, "peer_key_version": 1},
		"ciphertext_b64": base64.StdEncoding.EncodeToString(ct),
		"nonce_b64":      base64.StdEncoding.EncodeToString(n1),
		"msg_salt_b64":   base64.StdEncoding.EncodeToString(s1),
	}, nil)
	if st != http.StatusCreated {
		t.Fatalf("send DM failed: status=%d err=%+v", st, msgEnv.Error)
	}
	var sentRes struct {
		Message domain.MessageDTO `json:"message"`
	}
	_ = json.Unmarshal(msgEnv.Data, &sentRes)
	if sentRes.Message.Seq != 1 {
		t.Fatalf("expected seq=1, got %d", sentRes.Message.Seq)
	}

	// Verify zero plaintext exists in SQLite messages row!
	var dbCiphertext []byte
	if err := env.store.Read.QueryRow(`SELECT ciphertext FROM messages WHERE id = ?`, sentRes.Message.ID).Scan(&dbCiphertext); err != nil {
		t.Fatalf("query db ciphertext: %v", err)
	}
	if bytes.Contains(dbCiphertext, []byte("SECRET_PLAINTEXT_MARKER")) || bytes.Contains(dbCiphertext, []byte("下午三点")) {
		t.Fatalf("CRITICAL CONSTITUTION VIOLATION: plaintext leaked into SQLite!")
	}

	// Bob receives message.new over real WebSocket and decrypts it end-to-end!
	newFrame := readWSFrame(t, bobWS, "message.new", 3*time.Second)
	var wsMsgPayload struct {
		Message domain.MessageDTO `json:"message"`
	}
	_ = json.Unmarshal(newFrame.Payload, &wsMsgPayload)
	decrypted := decryptDM(bob, alice.userID, alice.dhPub, wsMsgPayload.Message)
	if decrypted != secretPlaintext {
		t.Fatalf("E2EE decrypt mismatch: got %q, want %q", decrypted, secretPlaintext)
	}

	// Bob sends read.ack via WebSocket; Alice must receive read.receipt!
	ackBytes, _ := json.Marshal(domain.WSFrame{
		Type: "read.ack",
		Ts:   env.clock.NowMs(),
		Payload: map[string]any{
			"conversation_id": accRes.ConversationID,
			"last_read_seq":   1,
		},
	})
	wctx, wcancel := context.WithTimeout(context.Background(), 3*time.Second)
	if err := bobWS.Write(wctx, websocket.MessageText, ackBytes); err != nil {
		wcancel()
		t.Fatalf("bob write read.ack: %v", err)
	}
	wcancel()

	receiptFrame := readWSFrame(t, aliceWS, "read.receipt", 3*time.Second)
	var receiptPayload struct {
		ConversationID string `json:"conversation_id"`
		UserID         string `json:"user_id"`
		LastReadSeq    int64  `json:"last_read_seq"`
	}
	_ = json.Unmarshal(receiptFrame.Payload, &receiptPayload)
	if receiptPayload.UserID != bob.userID || receiptPayload.LastReadSeq != 1 {
		t.Fatalf("unexpected read.receipt payload: %+v", receiptPayload)
	}

	// Advance FakeClock by 119 seconds (within 120s window) -> Alice recalls msg1 successfully!
	env.clock.Advance(119 * time.Second)
	st, recEnv, _ := alice.do(http.MethodPost, "/api/v1/conversations/"+accRes.ConversationID+"/messages/"+sentRes.Message.ID+"/recall", map[string]any{}, nil)
	if st != http.StatusOK {
		t.Fatalf("recall at 119s failed: status=%d err=%+v", st, recEnv.Error)
	}

	// Verify DB ciphertext, nonce, msg_salt, key_meta_json are physically NULL!
	var (
		dbStatus    string
		dbCT        []byte
		dbNonce     []byte
		dbSalt      []byte
		dbKeyMeta   *string
		dbRecalled  *int64
	)
	if err := env.store.Read.QueryRow(
		`SELECT status, ciphertext, nonce, msg_salt, key_meta_json, recalled_at_ms FROM messages WHERE id = ?`,
		sentRes.Message.ID,
	).Scan(&dbStatus, &dbCT, &dbNonce, &dbSalt, &dbKeyMeta, &dbRecalled); err != nil {
		t.Fatalf("query recalled msg: %v", err)
	}
	if dbStatus != domain.MsgStatusRecalled || dbCT != nil || dbNonce != nil || dbSalt != nil || dbKeyMeta != nil || dbRecalled == nil {
		t.Fatalf("expected recalled message fields physically NULL, got status=%s ct=%v nonce=%v salt=%v keyMeta=%v recalledAt=%v",
			dbStatus, dbCT, dbNonce, dbSalt, dbKeyMeta, dbRecalled)
	}

	// Bob receives message.recalled frame over WS.
	recFrame := readWSFrame(t, bobWS, "message.recalled", 3*time.Second)
	var recWS struct {
		MessageID  string `json:"message_id"`
		RecalledBy string `json:"recalled_by"`
	}
	_ = json.Unmarshal(recFrame.Payload, &recWS)
	if recWS.MessageID != sentRes.Message.ID || recWS.RecalledBy != alice.userID {
		t.Fatalf("unexpected message.recalled payload: %+v", recWS)
	}

	// Send msg2; verify non-sender (Bob) cannot recall (403); advance 121s -> Alice recall fails with 422 RECALL_WINDOW_EXPIRED.
	ct2, n2, s2 := encryptDM(alice, bob.userID, bob.dhPub, bob.keyVer, accRes.ConversationID, "dm-msg-2", "second message")
	st, msg2Env, _ := alice.do(http.MethodPost, "/api/v1/conversations/"+accRes.ConversationID+"/messages", map[string]any{
		"client_msg_id":  "dm-msg-2",
		"msg_type":       "text",
		"key_epoch":      0,
		"key_meta":       map[string]any{"sender_key_version": 1, "peer_key_version": 1},
		"ciphertext_b64": base64.StdEncoding.EncodeToString(ct2),
		"nonce_b64":      base64.StdEncoding.EncodeToString(n2),
		"msg_salt_b64":   base64.StdEncoding.EncodeToString(s2),
	}, nil)
	if st != http.StatusCreated {
		t.Fatalf("send msg2 status=%d err=%+v", st, msg2Env.Error)
	}
	var sent2 struct {
		Message domain.MessageDTO `json:"message"`
	}
	_ = json.Unmarshal(msg2Env.Data, &sent2)

	// Non-sender recall must return 403 FORBIDDEN.
	st, errEnv, _ = bob.do(http.MethodPost, "/api/v1/conversations/"+accRes.ConversationID+"/messages/"+sent2.Message.ID+"/recall", map[string]any{}, nil)
	if st != http.StatusForbidden || errEnv.Error == nil || errEnv.Error.Code != domain.CodeForbidden {
		t.Fatalf("expected 403 FORBIDDEN for non-sender recall, got status=%d err=%+v", st, errEnv.Error)
	}

	// Advance FakeClock 121 seconds -> recall window expired!
	env.clock.Advance(121 * time.Second)
	st, errEnv, _ = alice.do(http.MethodPost, "/api/v1/conversations/"+accRes.ConversationID+"/messages/"+sent2.Message.ID+"/recall", map[string]any{}, nil)
	if st != http.StatusUnprocessableEntity || errEnv.Error == nil || errEnv.Error.Code != domain.CodeRecallWindowExpired {
		t.Fatalf("expected 422 RECALL_WINDOW_EXPIRED at 121s, got status=%d err=%+v", st, errEnv.Error)
	}

	// Remove friend -> subsequent DM send must return 403 NOT_FRIENDS.
	st, _, _ = alice.do(http.MethodDelete, "/api/v1/friends/"+bob.userID, nil, nil)
	if st != http.StatusOK {
		t.Fatalf("remove friend status=%d", st)
	}
	ct3, n3, s3 := encryptDM(alice, bob.userID, bob.dhPub, bob.keyVer, accRes.ConversationID, "dm-msg-3", "after unfriend")
	st, errEnv, _ = alice.do(http.MethodPost, "/api/v1/conversations/"+accRes.ConversationID+"/messages", map[string]any{
		"client_msg_id":  "dm-msg-3",
		"msg_type":       "text",
		"key_epoch":      0,
		"key_meta":       map[string]any{"sender_key_version": 1, "peer_key_version": 1},
		"ciphertext_b64": base64.StdEncoding.EncodeToString(ct3),
		"nonce_b64":      base64.StdEncoding.EncodeToString(n3),
		"msg_salt_b64":   base64.StdEncoding.EncodeToString(s3),
	}, nil)
	if st != http.StatusForbidden || errEnv.Error == nil || errEnv.Error.Code != domain.CodeNotFriends {
		t.Fatalf("expected 403 NOT_FRIENDS after unfriending, got status=%d err=%+v", st, errEnv.Error)
	}
}

// T3: Groups, epoch-based group key rotation, member join/kick isolation, group readers breakdown, and /sync.
func TestT3_GroupKeyRotationMemberIsolationReadersAndSync(t *testing.T) {
	env := newTestEnv(t, envOpts{powDifficulty: 0, rateMult: 100})
	alice := env.newClient()
	bob := env.newClient()
	charlie := env.newClient()

	alice.registerAndInitKeys("alice_t3", "Alice", "Pass123456!")
	bob.registerAndInitKeys("bob_t3", "Bob", "Pass123456!")
	charlie.registerAndInitKeys("charlie_t3", "Charlie", "Pass123456!")

	bobWS := bob.connectWS()

	// Alice creates group with Bob (current_key_epoch=0, needs_key_rotation=true).
	st, gEnv, _ := alice.do(http.MethodPost, "/api/v1/groups", map[string]any{
		"name":        "Core Engineering",
		"description": "E2EE Group",
		"join_policy": "approval",
		"member_ids":  []string{bob.userID},
	}, nil)
	if st != http.StatusCreated {
		t.Fatalf("create group status=%d err=%+v", st, gEnv.Error)
	}
	var gRes struct {
		Group domain.GroupDetailDTO `json:"group"`
	}
	_ = json.Unmarshal(gEnv.Data, &gRes)
	groupID := gRes.Group.ID
	if gRes.Group.CurrentKeyEpoch != 0 || !gRes.Group.NeedsKeyRotation {
		t.Fatalf("expected epoch=0 & needs_key_rotation=true, got %+v", gRes.Group)
	}

	// Sending a message before epoch=1 rotation MUST return 409 GROUP_KEY_ROTATION_REQUIRED.
	dummyCT := base64.StdEncoding.EncodeToString([]byte("ciphertext-bytes-1234567890"))
	dummyNonce := base64.StdEncoding.EncodeToString(make([]byte, 12))
	dummySalt := base64.StdEncoding.EncodeToString(make([]byte, 32))

	st, errEnv, _ := alice.do(http.MethodPost, "/api/v1/conversations/"+groupID+"/messages", map[string]any{
		"client_msg_id":  "grp-msg-early",
		"msg_type":       "text",
		"key_epoch":      1,
		"ciphertext_b64": dummyCT,
		"nonce_b64":      dummyNonce,
		"msg_salt_b64":   dummySalt,
	}, nil)
	if st != http.StatusConflict || errEnv.Error == nil || errEnv.Error.Code != domain.CodeGroupKeyRotationRequired {
		t.Fatalf("expected 409 GROUP_KEY_ROTATION_REQUIRED, got status=%d err=%+v", st, errEnv.Error)
	}

	// Alice rotates keys to epoch=1 covering [Alice, Bob].
	st, rotEnv, _ := alice.do(http.MethodPost, "/api/v1/groups/"+groupID+"/keys/rotate", map[string]any{
		"expected_epoch": 0,
		"envelopes":      makeGroupEnvelopes([]string{alice.userID, bob.userID}),
	}, nil)
	if st != http.StatusOK {
		t.Fatalf("rotate epoch=1 status=%d err=%+v", st, rotEnv.Error)
	}
	var rotRes service.RotateGroupKeysResult
	_ = json.Unmarshal(rotEnv.Data, &rotRes)
	if rotRes.KeyEpoch != 1 || rotRes.NeedsKeyRotation {
		t.Fatalf("expected key_epoch=1, needs_key_rotation=false, got %+v", rotRes)
	}
	_ = readWSFrame(t, bobWS, "group.key_rotated", 3*time.Second)

	// Send group message at epoch=1 -> succeeds and Bob receives message.new.
	st, m1Env, _ := alice.do(http.MethodPost, "/api/v1/conversations/"+groupID+"/messages", map[string]any{
		"client_msg_id":  "grp-msg-1",
		"msg_type":       "text",
		"key_epoch":      1,
		"ciphertext_b64": dummyCT,
		"nonce_b64":      dummyNonce,
		"msg_salt_b64":   dummySalt,
	}, nil)
	if st != http.StatusCreated {
		t.Fatalf("send grp msg1 status=%d err=%+v", st, m1Env.Error)
	}
	_ = readWSFrame(t, bobWS, "message.new", 3*time.Second)

	// Invite Charlie -> triggers needs_key_rotation=true!
	st, invEnv, _ := alice.do(http.MethodPost, "/api/v1/groups/"+groupID+"/invite", map[string]any{
		"user_ids": []string{charlie.userID},
	}, nil)
	if st != http.StatusOK {
		t.Fatalf("invite charlie status=%d err=%+v", st, invEnv.Error)
	}
	_ = readWSFrame(t, bobWS, "group.key_rotation_required", 3*time.Second)

	// Attempt to send at epoch=1 before rotating for Charlie must return 409 GROUP_KEY_ROTATION_REQUIRED.
	st, errEnv, _ = alice.do(http.MethodPost, "/api/v1/conversations/"+groupID+"/messages", map[string]any{
		"client_msg_id":  "grp-msg-blocked",
		"msg_type":       "text",
		"key_epoch":      1,
		"ciphertext_b64": dummyCT,
		"nonce_b64":      dummyNonce,
		"msg_salt_b64":   dummySalt,
	}, nil)
	if st != http.StatusConflict || errEnv.Error == nil || errEnv.Error.Code != domain.CodeGroupKeyRotationRequired {
		t.Fatalf("expected 409 GROUP_KEY_ROTATION_REQUIRED after invite, got status=%d err=%+v", st, errEnv.Error)
	}

	// Rotate missing Charlie must be rejected with 409 CONFLICT.
	st, errEnv, _ = alice.do(http.MethodPost, "/api/v1/groups/"+groupID+"/keys/rotate", map[string]any{
		"expected_epoch": 1,
		"envelopes":      makeGroupEnvelopes([]string{alice.userID, bob.userID}),
	}, nil)
	if st != http.StatusConflict {
		t.Fatalf("expected 409 CONFLICT when envelopes omit current member, got status=%d err=%+v", st, errEnv.Error)
	}

	// Rotate epoch=2 covering [Alice, Bob, Charlie] succeeds.
	st, rot2Env, _ := alice.do(http.MethodPost, "/api/v1/groups/"+groupID+"/keys/rotate", map[string]any{
		"expected_epoch": 1,
		"envelopes":      makeGroupEnvelopes([]string{alice.userID, bob.userID, charlie.userID}),
	}, nil)
	if st != http.StatusOK {
		t.Fatalf("rotate epoch=2 status=%d err=%+v", st, rot2Env.Error)
	}

	// Verify Charlie's history isolation: Charlie only has epoch=2 envelope, NOT epoch=1!
	st, chEnvs, _ := charlie.do(http.MethodGet, "/api/v1/groups/"+groupID+"/keys/envelopes?after_epoch=0", nil, nil)
	if st != http.StatusOK {
		t.Fatalf("charlie list envelopes status=%d err=%+v", st, chEnvs.Error)
	}
	var envListRes struct {
		Envelopes []domain.GroupKeyEnvelopeDTO `json:"envelopes"`
	}
	_ = json.Unmarshal(chEnvs.Data, &envListRes)
	if len(envListRes.Envelopes) != 1 || envListRes.Envelopes[0].KeyEpoch != 2 {
		t.Fatalf("history isolation failed: expected only epoch=2 for Charlie, got %+v", envListRes.Envelopes)
	}

	// Send group msg2 at epoch=2 (seq=2).
	st, m2Env, _ := alice.do(http.MethodPost, "/api/v1/conversations/"+groupID+"/messages", map[string]any{
		"client_msg_id":  "grp-msg-2",
		"msg_type":       "text",
		"key_epoch":      2,
		"ciphertext_b64": dummyCT,
		"nonce_b64":      dummyNonce,
		"msg_salt_b64":   dummySalt,
	}, nil)
	if st != http.StatusCreated {
		t.Fatalf("send grp msg2 status=%d err=%+v", st, m2Env.Error)
	}
	var m2Res struct {
		Message domain.MessageDTO `json:"message"`
	}
	_ = json.Unmarshal(m2Env.Data, &m2Res)

	// Bob marks seq=2 read via REST; Charlie leaves unread.
	st, _, _ = bob.do(http.MethodPost, "/api/v1/conversations/"+groupID+"/read", map[string]any{
		"last_read_seq": m2Res.Message.Seq,
	}, nil)
	if st != http.StatusOK {
		t.Fatalf("bob mark read status=%d", st)
	}

	// Query /readers for msg2: read_members=[Bob], unread_members=[Charlie].
	st, readersEnv, _ := alice.do(http.MethodGet, "/api/v1/conversations/"+groupID+"/messages/"+m2Res.Message.ID+"/readers", nil, nil)
	if st != http.StatusOK {
		t.Fatalf("get readers status=%d err=%+v", st, readersEnv.Error)
	}
	var readers domain.MessageReadersDTO
	_ = json.Unmarshal(readersEnv.Data, &readers)
	if len(readers.ReadMembers) != 1 || readers.ReadMembers[0].UserID != bob.userID {
		t.Fatalf("expected Bob in read_members, got %+v", readers.ReadMembers)
	}
	if len(readers.UnreadMembers) != 1 || readers.UnreadMembers[0].UserID != charlie.userID {
		t.Fatalf("expected Charlie in unread_members, got %+v", readers.UnreadMembers)
	}

	// Promote Bob to admin, Bob kicks Charlie -> triggers rotation; Alice rotates to epoch=3 for [Alice, Bob].
	st, _, _ = alice.do(http.MethodPatch, "/api/v1/groups/"+groupID+"/members/"+bob.userID+"/role", map[string]any{
		"role": "admin",
	}, nil)
	if st != http.StatusOK {
		t.Fatalf("promote bob to admin failed: %d", st)
	}
	st, _, _ = bob.do(http.MethodDelete, "/api/v1/groups/"+groupID+"/members/"+charlie.userID, nil, nil)
	if st != http.StatusOK {
		t.Fatalf("bob kick charlie failed: %d", st)
	}
	st, _, _ = alice.do(http.MethodPost, "/api/v1/groups/"+groupID+"/keys/rotate", map[string]any{
		"expected_epoch": 2,
		"envelopes":      makeGroupEnvelopes([]string{alice.userID, bob.userID}),
	}, nil)
	if st != http.StatusOK {
		t.Fatalf("rotate epoch=3 after kick failed: %d", st)
	}

	// Kicked Charlie cannot fetch group envelopes or send messages (403 FORBIDDEN).
	st, _, _ = charlie.do(http.MethodGet, "/api/v1/groups/"+groupID+"/keys/envelopes", nil, nil)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for kicked member fetching envelopes, got %d", st)
	}

	// /sync returns incremental conversation events for Alice.
	st, syncEnv, _ := alice.do(http.MethodGet, "/api/v1/sync?after_event_id=0&limit=100", nil, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /sync status=%d err=%+v", st, syncEnv.Error)
	}
	var syncRes service.SyncEventsResult
	_ = json.Unmarshal(syncEnv.Data, &syncRes)
	if len(syncRes.Events) < 5 || syncRes.LatestEventID == 0 {
		t.Fatalf("expected multiple incremental sync events, got count=%d latest=%d", len(syncRes.Events), syncRes.LatestEventID)
	}
}

// T4: Super admin initialization, immediate user ban (WS force_disconnect + session revocation + 403 USER_BANNED),
// group ban (WS group.banned + write blocks + voluntary leave still allowed), unban recovery,
// last super_admin protection, timed ban lazy unban, and audit log verification.
func TestT4_SuperAdminBanGovernanceAndAudit(t *testing.T) {
	env := newTestEnv(t, envOpts{powDifficulty: 0, rateMult: 100})

	// Bootstrap super_admin idempotently.
	adminUser, created, err := env.app.Auth.EnsureBootstrapAdmin(context.Background(), "root_admin", "SuperAdminPass123!")
	if err != nil || !created || adminUser.SystemRole != domain.RoleSuperAdmin {
		t.Fatalf("EnsureBootstrapAdmin first call: user=%+v created=%v err=%v", adminUser, created, err)
	}
	_, createdAgain, err := env.app.Auth.EnsureBootstrapAdmin(context.Background(), "root_admin", "DifferentPass999!")
	if err != nil || createdAgain {
		t.Fatalf("EnsureBootstrapAdmin second call must be idempotent: created=%v err=%v", createdAgain, err)
	}

	admin := env.newClient()
	st, envResp := admin.loginWithPassword("root_admin", "SuperAdminPass123!", false)
	if st != http.StatusOK {
		t.Fatalf("admin login failed: status=%d err=%+v", st, envResp.Error)
	}

	alice := env.newClient()
	bob := env.newClient()
	alice.registerAndInitKeys("alice_t4", "Alice", "Pass123456!")
	bob.registerAndInitKeys("bob_t4", "Bob", "Pass123456!")

	// Non-admin cannot access /api/v1/admin/* endpoints.
	st, _, _ = alice.do(http.MethodGet, "/api/v1/admin/users", nil, nil)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin calling /admin/users, got %d", st)
	}

	// Super admin cannot ban self.
	st, _, _ = admin.do(http.MethodPost, "/api/v1/admin/users/"+admin.userID+"/ban", map[string]any{
		"reason": "self test",
	}, nil)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 when admin attempts self-ban, got %d", st)
	}

	// Verify last-super-admin protection in service layer.
	syntheticAdmin := &domain.User{ID: "other-admin-id", SystemRole: domain.RoleSuperAdmin}
	_, err = env.app.Admin.BanUser(context.Background(), syntheticAdmin, admin.userID, "try ban last admin", 0)
	if appErr, ok := domain.AsAppError(err); !ok || appErr.Status != http.StatusConflict {
		t.Fatalf("expected 409 CONFLICT protecting last active super_admin, got err=%v", err)
	}

	// Create a group with Alice (owner) & Bob (member) and rotate to epoch=1.
	st, gEnv, _ := alice.do(http.MethodPost, "/api/v1/groups", map[string]any{
		"name":        "Governed Group",
		"join_policy": "open",
		"member_ids":  []string{bob.userID},
	}, nil)
	if st != http.StatusCreated {
		t.Fatalf("create group status=%d", st)
	}
	var gRes struct {
		Group domain.GroupDetailDTO `json:"group"`
	}
	_ = json.Unmarshal(gEnv.Data, &gRes)
	groupID := gRes.Group.ID

	st, _, _ = alice.do(http.MethodPost, "/api/v1/groups/"+groupID+"/keys/rotate", map[string]any{
		"expected_epoch": 0,
		"envelopes":      makeGroupEnvelopes([]string{alice.userID, bob.userID}),
	}, nil)
	if st != http.StatusOK {
		t.Fatalf("rotate epoch=1 status=%d", st)
	}

	// Connect both Alice and Bob over real WebSockets.
	aliceWS := alice.connectWS()
	bobWS := bob.connectWS()

	// Issue a spare WS ticket for Bob right BEFORE ban to verify handshake also blocks banned users.
	st, tkEnv, _ := bob.do(http.MethodPost, "/api/v1/ws/ticket", map[string]any{}, nil)
	if st != http.StatusOK {
		t.Fatalf("issue spare ticket status=%d", st)
	}
	var spareTicket service.WSTicketResult
	_ = json.Unmarshal(tkEnv.Data, &spareTicket)

	// Super admin bans Bob with a 10-minute temporary ban.
	st, banEnv, _ := admin.do(http.MethodPost, "/api/v1/admin/users/"+bob.userID+"/ban", map[string]any{
		"reason":           "spamming internal chat",
		"duration_minutes": 10,
	}, nil)
	if st != http.StatusOK {
		t.Fatalf("ban bob status=%d err=%+v", st, banEnv.Error)
	}

	// Bob's active WS MUST immediately receive system.force_disconnect and close!
	forceFrame := readWSFrame(t, bobWS, "system.force_disconnect", 3*time.Second)
	var forcePayload struct {
		Reason string `json:"reason"`
		Detail string `json:"detail"`
	}
	_ = json.Unmarshal(forceFrame.Payload, &forcePayload)
	if forcePayload.Reason != "user_banned" || forcePayload.Detail != "spamming internal chat" {
		t.Fatalf("unexpected force_disconnect payload: %+v", forcePayload)
	}
	// Subsequent read on bobWS must fail because the server closed the socket.
	rctx, rcancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, _, readErr := bobWS.Read(rctx)
	rcancel()
	if readErr == nil {
		t.Fatalf("expected bobWS to be closed after system.force_disconnect")
	}

	// Bob's revoked session cookie must fail on HTTP API (401 UNAUTHORIZED).
	st, _, _ = bob.do(http.MethodGet, "/api/v1/auth/me", nil, nil)
	if st != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked session after ban, got %d", st)
	}

	// Bob's pre-issued WS ticket must be rejected with 403 USER_BANNED.
	st, errEnv, _ := bob.do(http.MethodGet, "/api/v1/ws?ticket="+spareTicket.Ticket, nil, nil)
	if st != http.StatusForbidden || errEnv.Error == nil || errEnv.Error.Code != domain.CodeUserBanned {
		t.Fatalf("expected 403 USER_BANNED on WS upgrade for banned user, got status=%d err=%+v", st, errEnv.Error)
	}

	// Bob attempting to re-login while banned MUST receive 403 USER_BANNED with reason & banned_until_ms.
	st, loginBanEnv := bob.loginWithPassword("bob_t4", "Pass123456!", false)
	if st != http.StatusForbidden || loginBanEnv.Error == nil || loginBanEnv.Error.Code != domain.CodeUserBanned {
		t.Fatalf("expected 403 USER_BANNED on login, got status=%d err=%+v", st, loginBanEnv.Error)
	}
	if loginBanEnv.Error.Details["ban_reason"] != "spamming internal chat" || loginBanEnv.Error.Details["banned_until_ms"] == nil {
		t.Fatalf("expected ban details on 403 USER_BANNED, got %+v", loginBanEnv.Error.Details)
	}

	// Unban Bob via admin API and verify Bob can log in again.
	st, _, _ = admin.do(http.MethodPost, "/api/v1/admin/users/"+bob.userID+"/unban", map[string]any{
		"reason": "appeal approved",
	}, nil)
	if st != http.StatusOK {
		t.Fatalf("unban bob failed: %d", st)
	}
	st, _ = bob.loginWithPassword("bob_t4", "Pass123456!", false)
	if st != http.StatusOK {
		t.Fatalf("expected bob login 200 after unban, got %d", st)
	}

	// Super admin bans the group -> Alice receives group.banned on WS!
	st, banGrpEnv, _ := admin.do(http.MethodPost, "/api/v1/admin/groups/"+groupID+"/ban", map[string]any{
		"reason": "group policy breach",
	}, nil)
	if st != http.StatusOK {
		t.Fatalf("ban group status=%d err=%+v", st, banGrpEnv.Error)
	}
	grpBanFrame := readWSFrame(t, aliceWS, "group.banned", 3*time.Second)
	var grpBanPayload struct {
		GroupID string `json:"group_id"`
		Reason  string `json:"reason"`
	}
	_ = json.Unmarshal(grpBanFrame.Payload, &grpBanPayload)
	if grpBanPayload.GroupID != groupID || grpBanPayload.Reason != "group policy breach" {
		t.Fatalf("unexpected group.banned payload: %+v", grpBanPayload)
	}

	// Banned group blocks sending messages, rotating keys, and joining with 403 GROUP_BANNED.
	dummyCT := base64.StdEncoding.EncodeToString([]byte("blocked-group-ciphertext"))
	dummyNonce := base64.StdEncoding.EncodeToString(make([]byte, 12))
	dummySalt := base64.StdEncoding.EncodeToString(make([]byte, 32))

	st, errEnv, _ = alice.do(http.MethodPost, "/api/v1/conversations/"+groupID+"/messages", map[string]any{
		"client_msg_id":  "banned-grp-msg",
		"msg_type":       "text",
		"key_epoch":      1,
		"ciphertext_b64": dummyCT,
		"nonce_b64":      dummyNonce,
		"msg_salt_b64":   dummySalt,
	}, nil)
	if st != http.StatusForbidden || errEnv.Error == nil || errEnv.Error.Code != domain.CodeGroupBanned {
		t.Fatalf("expected 403 GROUP_BANNED sending to banned group, got status=%d err=%+v", st, errEnv.Error)
	}

	st, errEnv, _ = alice.do(http.MethodPost, "/api/v1/groups/"+groupID+"/keys/rotate", map[string]any{
		"expected_epoch": 1,
		"envelopes":      makeGroupEnvelopes([]string{alice.userID, bob.userID}),
	}, nil)
	if st != http.StatusForbidden || errEnv.Error == nil || errEnv.Error.Code != domain.CodeGroupBanned {
		t.Fatalf("expected 403 GROUP_BANNED rotating keys in banned group, got status=%d err=%+v", st, errEnv.Error)
	}

	// Regular member Bob MUST still be allowed to voluntarily leave the banned group!
	st, _, _ = bob.do(http.MethodDelete, "/api/v1/groups/"+groupID+"/members/"+bob.userID, nil, nil)
	if st != http.StatusOK {
		t.Fatalf("expected regular member to be able to leave banned group (200), got %d", st)
	}

	// Super admin unbans the group -> Alice receives group.unbanned and can rotate & chat again!
	st, _, _ = admin.do(http.MethodPost, "/api/v1/admin/groups/"+groupID+"/unban", map[string]any{
		"reason": "resolved",
	}, nil)
	if st != http.StatusOK {
		t.Fatalf("unban group failed: %d", st)
	}
	_ = readWSFrame(t, aliceWS, "group.unbanned", 3*time.Second)

	// Rotate for remaining member [Alice] and send a message successfully.
	st, _, _ = alice.do(http.MethodPost, "/api/v1/groups/"+groupID+"/keys/rotate", map[string]any{
		"expected_epoch": 1,
		"envelopes":      makeGroupEnvelopes([]string{alice.userID}),
	}, nil)
	if st != http.StatusOK {
		t.Fatalf("rotate after unban failed: %d", st)
	}
	st, _, _ = alice.do(http.MethodPost, "/api/v1/conversations/"+groupID+"/messages", map[string]any{
		"client_msg_id":  "unbanned-grp-msg",
		"msg_type":       "text",
		"key_epoch":      2,
		"ciphertext_b64": dummyCT,
		"nonce_b64":      dummyNonce,
		"msg_salt_b64":   dummySalt,
	}, nil)
	if st != http.StatusCreated {
		t.Fatalf("send after unban failed: %d", st)
	}

	// Verify timed ban lazy expiration: ban Bob for 5 minutes, advance FakeClock 6 minutes, Bob logs in cleanly!
	st, _, _ = admin.do(http.MethodPost, "/api/v1/admin/users/"+bob.userID+"/ban", map[string]any{
		"reason":           "short cooldown",
		"duration_minutes": 5,
	}, nil)
	if st != http.StatusOK {
		t.Fatalf("timed ban bob failed: %d", st)
	}
	env.clock.Advance(6 * time.Minute)
	st, _ = bob.loginWithPassword("bob_t4", "Pass123456!", false)
	if st != http.StatusOK {
		t.Fatalf("expected lazy unban login 200 after timed ban expiry, got %d", st)
	}

	// Verify all admin actions were recorded in admin_audit_logs!
	st, auditEnv, _ := admin.do(http.MethodGet, "/api/v1/admin/audit-logs?page=1&page_size=20", nil, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /admin/audit-logs status=%d err=%+v", st, auditEnv.Error)
	}
	var auditRes service.ListAuditLogsResult
	_ = json.Unmarshal(auditEnv.Data, &auditRes)
	if auditRes.Total < 5 || len(auditRes.Logs) < 5 {
		t.Fatalf("expected at least 5 audit log entries, got total=%d len=%d", auditRes.Total, len(auditRes.Logs))
	}
	seenActions := map[string]bool{}
	for _, l := range auditRes.Logs {
		seenActions[l.Action] = true
		if l.AdminID != admin.userID || l.AdminUsername != "root_admin" {
			t.Fatalf("unexpected audit log admin metadata: %+v", l)
		}
	}
	for _, want := range []string{"ban_user", "unban_user", "ban_group", "unban_group"} {
		if !seenActions[want] {
			t.Fatalf("missing expected audit action %q in logs: %+v", want, seenActions)
		}
	}
}

// T5: Key backup update & key reset (v2), DM message idempotency & pagination, group policies
// (open/approval/invite_only), owner transfer & disband, register rate-limit (3/hour/IP),
// and cold-start BootstrapCaches reload from SQLite.
func TestT5_AdditionalFlowsAndColdStartBootstrap(t *testing.T) {
	// 1. Verify registration IP rate limit (3/hour/IP) with default multiplier=1.
	rlEnv := newTestEnv(t, envOpts{powDifficulty: 0, rateMult: 1})
	for i := 1; i <= 3; i++ {
		u := rlEnv.newClient()
		u.registerAndInitKeys(fmt.Sprintf("rl_user_%d", i), fmt.Sprintf("User %d", i), "Pass123456!")
	}
	u4 := rlEnv.newClient()
	chID, ans, nonce := u4.solveChallenge()
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	ver := security.DeriveClientAuthVerifierForCLI("Pass123456!", salt)
	st, errEnv, resp := u4.do(http.MethodPost, "/api/v1/auth/register", map[string]any{
		"username":          "rl_user_4",
		"display_name":      "User 4",
		"auth_salt_b64":     base64.StdEncoding.EncodeToString(salt),
		"auth_verifier_b64": base64.StdEncoding.EncodeToString(ver),
		"challenge_id":      chID,
		"captcha_answer":    ans,
		"pow_nonce":         nonce,
	}, nil)
	if st != http.StatusTooManyRequests || errEnv.Error == nil || errEnv.Error.Code != domain.CodeRateLimited {
		t.Fatalf("expected 429 RATE_LIMITED on 4th registration in 1 hour, got status=%d err=%+v", st, errEnv.Error)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429 response")
	}

	// 2. Key backup update & key reset (v2), message idempotency, pagination, group policies, and cold-start cache bootstrap.
	env := newTestEnv(t, envOpts{powDifficulty: 0, rateMult: 100})
	alice := env.newClient()
	bob := env.newClient()
	charlie := env.newClient()
	alice.registerAndInitKeys("alice_t5", "Alice", "Pass123456!")
	bob.registerAndInitKeys("bob_t5", "Bob", "Pass123456!")
	charlie.registerAndInitKeys("charlie_t5", "Charlie", "Pass123456!")

	// Backup-only update (passphrase change keeps key_version=1).
	n1 := make([]byte, 12)
	s1 := make([]byte, 32)
	_, _ = rand.Read(n1)
	_, _ = rand.Read(s1)
	st, updEnv, _ := alice.do(http.MethodPut, "/api/v1/keys/backup", map[string]any{
		"backup": map[string]any{
			"encrypted_blob_b64": base64.StdEncoding.EncodeToString([]byte("re-encrypted-backup-v1")),
			"cipher_nonce_b64":   base64.StdEncoding.EncodeToString(n1),
			"kdf_alg":            "argon2id",
			"kdf_salt_b64":       base64.StdEncoding.EncodeToString(s1),
			"kdf_params":         map[string]any{"m": 65536, "t": 3, "p": 1},
		},
	}, nil)
	if st != http.StatusOK {
		t.Fatalf("backup-only update failed: status=%d err=%+v", st, updEnv.Error)
	}

	// Key reset with wrong key_version (must be current+1 = 2) fails with 409 CONFLICT.
	alice.generateKeyPair()
	sigV2 := alice.signKeyBinding(2)
	st, errEnv, _ = alice.do(http.MethodPut, "/api/v1/keys/backup", map[string]any{
		"identity_sign_pub_b64": base64.StdEncoding.EncodeToString(alice.signPub),
		"identity_dh_pub_b64":   base64.StdEncoding.EncodeToString(alice.dhPub),
		"dh_pub_signature_b64":  base64.StdEncoding.EncodeToString(sigV2),
		"key_version":           1,
		"backup": map[string]any{
			"encrypted_blob_b64": base64.StdEncoding.EncodeToString([]byte("backup-v2")),
			"cipher_nonce_b64":   base64.StdEncoding.EncodeToString(n1),
			"kdf_alg":            "argon2id",
			"kdf_salt_b64":       base64.StdEncoding.EncodeToString(s1),
			"kdf_params":         map[string]any{"m": 65536, "t": 3, "p": 1},
		},
	}, nil)
	if st != http.StatusConflict {
		t.Fatalf("expected 409 CONFLICT for wrong key_version on reset, got %d", st)
	}

	// Key reset with key_version=2 and valid self-signature succeeds.
	st, updEnv, _ = alice.do(http.MethodPut, "/api/v1/keys/backup", map[string]any{
		"identity_sign_pub_b64": base64.StdEncoding.EncodeToString(alice.signPub),
		"identity_dh_pub_b64":   base64.StdEncoding.EncodeToString(alice.dhPub),
		"dh_pub_signature_b64":  base64.StdEncoding.EncodeToString(sigV2),
		"key_version":           2,
		"backup": map[string]any{
			"encrypted_blob_b64": base64.StdEncoding.EncodeToString([]byte("backup-v2")),
			"cipher_nonce_b64":   base64.StdEncoding.EncodeToString(n1),
			"kdf_alg":            "argon2id",
			"kdf_salt_b64":       base64.StdEncoding.EncodeToString(s1),
			"kdf_params":         map[string]any{"m": 65536, "t": 3, "p": 1},
		},
	}, nil)
	if st != http.StatusOK {
		t.Fatalf("key reset v2 failed: status=%d err=%+v", st, updEnv.Error)
	}
	alice.keyVer = 2

	// Group policies: create approval group, test join request + review, patch to open, transfer owner, disband.
	st, gEnv, _ := alice.do(http.MethodPost, "/api/v1/groups", map[string]any{
		"name":        "Policy Lab",
		"description": "Testing policies",
		"join_policy": "approval",
	}, nil)
	if st != http.StatusCreated {
		t.Fatalf("create group status=%d", st)
	}
	var gRes struct {
		Group domain.GroupDetailDTO `json:"group"`
	}
	_ = json.Unmarshal(gEnv.Data, &gRes)
	groupID := gRes.Group.ID

	// Owner cannot leave directly before transferring ownership (409).
	st, _, _ = alice.do(http.MethodDelete, "/api/v1/groups/"+groupID+"/members/"+alice.userID, nil, nil)
	if st != http.StatusConflict {
		t.Fatalf("expected 409 when owner attempts to leave directly, got %d", st)
	}

	// Bob submits approval join request; Alice lists & approves.
	st, jEnv, _ := bob.do(http.MethodPost, "/api/v1/groups/"+groupID+"/join", map[string]any{"note": "let me in"}, nil)
	if st != http.StatusOK {
		t.Fatalf("bob join approval group status=%d err=%+v", st, jEnv.Error)
	}
	var jRes service.JoinGroupResult
	_ = json.Unmarshal(jEnv.Data, &jRes)
	if jRes.Joined || jRes.Request == nil {
		t.Fatalf("expected pending join request, got %+v", jRes)
	}
	st, listReqEnv, _ := alice.do(http.MethodGet, "/api/v1/groups/"+groupID+"/join-requests", nil, nil)
	if st != http.StatusOK {
		t.Fatalf("list join requests status=%d err=%+v", st, listReqEnv.Error)
	}
	st, _, _ = alice.do(http.MethodPost, "/api/v1/groups/"+groupID+"/join-requests/"+jRes.Request.ID+"/review", map[string]any{
		"action": "accept",
	}, nil)
	if st != http.StatusOK {
		t.Fatalf("approve join request status=%d", st)
	}

	// Patch group to invite_only -> Charlie join rejected (403); patch to open -> Charlie joins immediately!
	st, _, _ = alice.do(http.MethodPatch, "/api/v1/groups/"+groupID, map[string]any{
		"join_policy": "invite_only",
	}, nil)
	if st != http.StatusOK {
		t.Fatalf("patch group invite_only status=%d", st)
	}
	st, _, _ = charlie.do(http.MethodPost, "/api/v1/groups/"+groupID+"/join", map[string]any{}, nil)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 joining invite_only group, got %d", st)
	}

	st, _, _ = alice.do(http.MethodPatch, "/api/v1/groups/"+groupID, map[string]any{
		"join_policy": "open",
	}, nil)
	if st != http.StatusOK {
		t.Fatalf("patch group open status=%d", st)
	}
	st, jOpenEnv, _ := charlie.do(http.MethodPost, "/api/v1/groups/"+groupID+"/join", map[string]any{}, nil)
	if st != http.StatusOK {
		t.Fatalf("charlie join open group status=%d err=%+v", st, jOpenEnv.Error)
	}
	var jOpenRes service.JoinGroupResult
	_ = json.Unmarshal(jOpenEnv.Data, &jOpenRes)
	if !jOpenRes.Joined {
		t.Fatalf("expected immediate joined=true for open group")
	}

	// Rotate epoch=1, send 3 messages (testing idempotency on msg1), and verify pagination + /conversations!
	st, _, _ = alice.do(http.MethodPost, "/api/v1/groups/"+groupID+"/keys/rotate", map[string]any{
		"expected_epoch": 0,
		"envelopes":      makeGroupEnvelopes([]string{alice.userID, bob.userID, charlie.userID}),
	}, nil)
	if st != http.StatusOK {
		t.Fatalf("rotate epoch=1 status=%d", st)
	}
	dummyCT := base64.StdEncoding.EncodeToString([]byte("group-msg-ciphertext"))
	dummyNonce := base64.StdEncoding.EncodeToString(make([]byte, 12))
	dummySalt := base64.StdEncoding.EncodeToString(make([]byte, 32))

	var firstID string
	for i := 1; i <= 3; i++ {
		st, mEnv, _ := alice.do(http.MethodPost, "/api/v1/conversations/"+groupID+"/messages", map[string]any{
			"client_msg_id":  fmt.Sprintf("idem-%d", i),
			"msg_type":       "text",
			"key_epoch":      1,
			"ciphertext_b64": dummyCT,
			"nonce_b64":      dummyNonce,
			"msg_salt_b64":   dummySalt,
		}, nil)
		if st != http.StatusCreated {
			t.Fatalf("send msg %d status=%d", i, st)
		}
		if i == 1 {
			var m struct {
				Message domain.MessageDTO `json:"message"`
			}
			_ = json.Unmarshal(mEnv.Data, &m)
			firstID = m.Message.ID
		}
	}
	// Duplicate client_msg_id "idem-1" returns exact same ID and seq=1.
	st, dupEnv, _ := alice.do(http.MethodPost, "/api/v1/conversations/"+groupID+"/messages", map[string]any{
		"client_msg_id":  "idem-1",
		"msg_type":       "text",
		"key_epoch":      1,
		"ciphertext_b64": dummyCT,
		"nonce_b64":      dummyNonce,
		"msg_salt_b64":   dummySalt,
	}, nil)
	if st != http.StatusCreated {
		t.Fatalf("idempotent retry status=%d", st)
	}
	var dupRes struct {
		Message domain.MessageDTO `json:"message"`
	}
	_ = json.Unmarshal(dupEnv.Data, &dupRes)
	if dupRes.Message.ID != firstID || dupRes.Message.Seq != 1 {
		t.Fatalf("idempotency failed: got id=%s seq=%d, want id=%s seq=1", dupRes.Message.ID, dupRes.Message.Seq, firstID)
	}

	// Pagination: limit=2 returns seq 2,3 with has_more=true.
	st, pageEnv, _ := alice.do(http.MethodGet, "/api/v1/conversations/"+groupID+"/messages?limit=2", nil, nil)
	if st != http.StatusOK {
		t.Fatalf("list messages status=%d", st)
	}
	var pageRes service.MessagesResult
	_ = json.Unmarshal(pageEnv.Data, &pageRes)
	if len(pageRes.Messages) != 2 || !pageRes.HasMore || pageRes.Messages[0].Seq != 2 || pageRes.Messages[1].Seq != 3 {
		t.Fatalf("unexpected message page: %+v", pageRes)
	}

	// /conversations lists the group summary cleanly.
	st, convEnv, _ := alice.do(http.MethodGet, "/api/v1/conversations", nil, nil)
	if st != http.StatusOK {
		t.Fatalf("list conversations status=%d", st)
	}
	var convRes service.ConversationsResult
	_ = json.Unmarshal(convEnv.Data, &convRes)
	if len(convRes.Conversations) != 1 || convRes.Conversations[0].LastSeq != 3 {
		t.Fatalf("unexpected conversation summaries: %+v", convRes)
	}

	// Transfer owner Alice -> Bob, then Bob disbands group -> sending message blocked (403).
	st, _, _ = alice.do(http.MethodPost, "/api/v1/groups/"+groupID+"/transfer-owner", map[string]any{
		"new_owner_id": bob.userID,
	}, nil)
	if st != http.StatusOK {
		t.Fatalf("transfer owner status=%d", st)
	}
	st, _, _ = bob.do(http.MethodDelete, "/api/v1/groups/"+groupID, nil, nil)
	if st != http.StatusOK {
		t.Fatalf("disband group status=%d", st)
	}
	st, _, _ = bob.do(http.MethodPost, "/api/v1/conversations/"+groupID+"/messages", map[string]any{
		"client_msg_id":  "after-disband",
		"msg_type":       "text",
		"key_epoch":      1,
		"ciphertext_b64": dummyCT,
		"nonce_b64":      dummyNonce,
		"msg_salt_b64":   dummySalt,
	}, nil)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 sending to disbanded group, got %d", st)
	}

	// 3. Verify cold-start BootstrapCaches reloads banned users & banned groups from SQLite.
	adminUser, _, err := env.app.Auth.EnsureBootstrapAdmin(context.Background(), "cold_admin", "ColdAdmin123!")
	if err != nil {
		t.Fatalf("ensure cold admin: %v", err)
	}
	if _, err := env.app.Admin.BanUser(context.Background(), adminUser, charlie.userID, "cold-ban-user", 0); err != nil {
		t.Fatalf("ban charlie: %v", err)
	}
	if _, err := env.app.Admin.BanGroup(context.Background(), adminUser, groupID, "cold-ban-group"); err != nil {
		t.Fatalf("ban group: %v", err)
	}

	freshBannedUsers := cache.NewBannedUserCache()
	freshBannedGroups := cache.NewBannedGroupCache()
	freshApp := service.NewApp(service.Deps{
		Repo:         env.repo,
		Cfg:          env.app.Cfg,
		Clock:        env.clock,
		BannedUsers:  freshBannedUsers,
		BannedGroups: freshBannedGroups,
	})
	if err := freshApp.BootstrapCaches(context.Background()); err != nil {
		t.Fatalf("freshApp.BootstrapCaches: %v", err)
	}
	if banned, entry, _ := freshBannedUsers.IsBanned(charlie.userID, env.clock.NowMs()); !banned || entry.Reason != "cold-ban-user" {
		t.Fatalf("BootstrapCaches did not reload banned user: banned=%v entry=%+v", banned, entry)
	}
	if banned, reason := freshBannedGroups.IsBanned(groupID); !banned || reason != "cold-ban-group" {
		t.Fatalf("BootstrapCaches did not reload banned group: banned=%v reason=%q", banned, reason)
	}
}
