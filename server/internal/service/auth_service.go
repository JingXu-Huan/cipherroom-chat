package service

import (
	"context"
	"encoding/base64"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"chat-server/internal/cache"
	"chat-server/internal/domain"
	"chat-server/internal/security"
)

var usernameRegex = regexp.MustCompile(`^[a-zA-Z0-9_-]{3,32}$`)

var (
	dummyHashOnce sync.Once
	dummyHashVal  string
)

// getDummyArgonHash returns a precomputed valid PHC Argon2id hash so failed logins
// for non-existent usernames execute the same Argon2id work as real accounts.
func getDummyArgonHash() string {
	dummyHashOnce.Do(func() {
		h, err := security.HashAuthVerifier([]byte("dummy-verifier-for-anti-enumeration-timing-0000"))
		if err == nil {
			dummyHashVal = h
		}
	})
	return dummyHashVal
}

const (
	authSaltBytes           = 16
	authVerifierBytes       = 32
	sessionTouchIntervalMs  = int64(5 * time.Minute / time.Millisecond)
	millisPerDay            = int64(24 * time.Hour / time.Millisecond)
)

// AuthService handles anti-scraping challenges, registration, login, session management,
// and bootstrap super admin provisioning.
type AuthService struct {
	d *Deps
}

// AuthParamsResult is returned by GetAuthParams.
type AuthParamsResult struct {
	AuthSaltB64       string `json:"auth_salt_b64"`
	ChallengeRequired bool   `json:"challenge_required"`
}

// RegisterInput contains validated fields for account registration.
type RegisterInput struct {
	Username        string
	DisplayName     string
	AuthSaltB64     string
	AuthVerifierB64 string
	ChallengeID     string
	CaptchaAnswer   string
	PoWNonce        string
	Website         string
	InviteCode      string
	IP              string
	UserAgent       string
}

// LoginInput contains fields for account login.
type LoginInput struct {
	Username        string
	AuthVerifierB64 string
	ChallengeID     string
	CaptchaAnswer   string
	PoWNonce        string
	IP              string
	UserAgent       string
}

// CreateChallenge generates a one-time SVG arithmetic CAPTCHA + optional PoW challenge.
func (s *AuthService) CreateChallenge(ctx context.Context, ip string) (*security.ChallengeView, error) {
	if err := s.d.allowRate("challenge:ip:"+ip, 30, time.Minute); err != nil {
		return nil, err
	}
	view, err := s.d.Challenges.Create()
	if err != nil {
		return nil, domain.ErrInternal(err)
	}
	return view, nil
}

// GetAuthParams returns the user's client pre-derivation salt or a deterministic fake salt
// for non-existent usernames to prevent username enumeration.
func (s *AuthService) GetAuthParams(ctx context.Context, username, ip string) (*AuthParamsResult, error) {
	if err := s.d.allowRate("auth_params:ip:"+ip, 30, time.Minute); err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(username)
	if trimmed == "" {
		return nil, domain.ErrInvalidArgument("用户名不能为空")
	}
	usernameLower := strings.ToLower(trimmed)

	var salt []byte
	u, err := s.d.Repo.GetUserByUsernameLower(ctx, usernameLower)
	if err == nil {
		salt = u.AuthSalt
	} else if appErr, ok := domain.AsAppError(err); ok && appErr.Code == domain.CodeNotFound {
		salt = security.FakeAuthSalt(s.d.Cfg.ServerPepper, usernameLower)
	} else {
		return nil, err
	}

	return &AuthParamsResult{
		AuthSaltB64:       base64.StdEncoding.EncodeToString(salt),
		ChallengeRequired: s.d.LoginGuard.NeedsChallenge(usernameLower),
	}, nil
}

// Register creates a new user account after validating honeypot, anti-scraping challenge,
// IP rate limits, and credentials, then issues a session.
func (s *AuthService) Register(ctx context.Context, in RegisterInput) (*domain.User, string, error) {
	// 1. Honeypot check: non-empty hidden field silently rate-limits automated bots.
	if strings.TrimSpace(in.Website) != "" {
		return nil, "", domain.NewAppError(http.StatusTooManyRequests, domain.CodeRateLimited, "请求过于频繁，请稍后重试").
			WithDetails(map[string]any{"retry_after_sec": 3600})
	}

	// 2. Burst guard against unauthenticated challenge-less spam.
	if err := s.d.allowRate("register_attempt:ip:"+in.IP, 20, time.Minute); err != nil {
		return nil, "", err
	}

	// 3. Validate mandatory challenge presence before burning the 3/hour registration quota.
	if strings.TrimSpace(in.ChallengeID) == "" {
		return nil, "", domain.NewAppError(http.StatusUnprocessableEntity, domain.CodeChallengeRequired, "请先完成人机验证挑战")
	}

	// 4. Optional internal invite registration code check.
	if s.d.Cfg.InviteRegistrationCode != "" && strings.TrimSpace(in.InviteCode) != s.d.Cfg.InviteRegistrationCode {
		return nil, "", domain.ErrForbidden("内部注册邀请码无效")
	}

	// 5. Validate username, display_name, auth_salt, auth_verifier.
	username := strings.TrimSpace(in.Username)
	if !usernameRegex.MatchString(username) {
		return nil, "", domain.ErrInvalidArgument("用户名须为 3~32 位字母、数字、下划线或连字符")
	}
	displayName := strings.TrimSpace(in.DisplayName)
	if n := runeLen(displayName); n < 1 || n > 40 {
		return nil, "", domain.ErrInvalidArgument("昵称长度须为 1~40 个字符")
	}

	authSalt, err := decodeBase64Strict(in.AuthSaltB64)
	if err != nil || len(authSalt) != authSaltBytes {
		return nil, "", domain.ErrInvalidArgument("auth_salt_b64 必须为 16 字节 Base64")
	}
	authVerifier, err := decodeBase64Strict(in.AuthVerifierB64)
	if err != nil || len(authVerifier) != authVerifierBytes {
		return nil, "", domain.ErrInvalidArgument("auth_verifier_b64 必须为 32 字节 Base64")
	}

	// 6. Enforce IP registration rate limit (3/hour/IP).
	if err := s.d.allowRate("register:ip:"+in.IP, 3, time.Hour); err != nil {
		return nil, "", err
	}

	// 7. Verify one-time CAPTCHA + PoW challenge.
	if err := s.d.Challenges.Verify(in.ChallengeID, in.CaptchaAnswer, in.PoWNonce); err != nil {
		return nil, "", err
	}

	// 8. Hash pre-derived verifier with server-side Argon2id.
	passwordHash, err := security.HashAuthVerifier(authVerifier)
	if err != nil {
		return nil, "", domain.ErrInternal(err)
	}

	uid, err := uuid.NewV7()
	if err != nil {
		return nil, "", domain.ErrInternal(err)
	}
	nowMs := s.d.Clock.NowMs()

	user := &domain.User{
		ID:             uid.String(),
		Username:       username,
		UsernameLower:  strings.ToLower(username),
		DisplayName:    displayName,
		AuthSalt:       authSalt,
		PasswordHash:   passwordHash,
		SystemRole:     domain.RoleUser,
		KeyInitialized: false,
		Status:         domain.UserStatusActive,
		CreatedAtMs:    nowMs,
		UpdatedAtMs:    nowMs,
	}

	if err := s.d.Repo.CreateUser(ctx, user); err != nil {
		return nil, "", err
	}

	rawToken, err := s.issueSession(ctx, user.ID, in.IP, in.UserAgent, nowMs)
	if err != nil {
		return nil, "", err
	}

	return user, rawToken, nil
}

// Login authenticates a user, enforces rate limits, lockout backoff, conditional challenges,
// and ban checks, then issues a session.
func (s *AuthService) Login(ctx context.Context, in LoginInput) (*domain.User, bool, string, error) {
	username := strings.TrimSpace(in.Username)
	if username == "" {
		return nil, false, "", domain.ErrInvalidArgument("用户名不能为空")
	}
	usernameLower := strings.ToLower(username)

	authVerifier, err := decodeBase64Strict(in.AuthVerifierB64)
	if err != nil || len(authVerifier) != authVerifierBytes {
		return nil, false, "", domain.ErrInvalidArgument("auth_verifier_b64 必须为 32 字节 Base64")
	}

	// 1. IP rate limit: 10/min/IP.
	if err := s.d.allowRate("login:ip:"+in.IP, 10, time.Minute); err != nil {
		return nil, false, "", err
	}

	// 2. Check exponential backoff lockout on this account.
	if locked, retryAfter := s.d.LoginGuard.CheckLocked(usernameLower); locked {
		return nil, false, "", domain.NewAppError(http.StatusTooManyRequests, domain.CodeRateLimited, "登录失败次数过多，账号已临时锁定，请稍后再试").
			WithDetails(map[string]any{
				"retry_after_sec": retryAfter,
				"locked":          true,
			})
	}

	// 3. Conditional challenge check (>= 3 consecutive failures).
	challengeID := strings.TrimSpace(in.ChallengeID)
	if s.d.LoginGuard.NeedsChallenge(usernameLower) && challengeID == "" {
		return nil, false, "", domain.NewAppError(http.StatusUnprocessableEntity, domain.CodeChallengeRequired, "登录失败次数较多，请先完成人机验证")
	}

	// 4. Account rate limit: 5/min/account.
	if err := s.d.allowRate("login:user:"+usernameLower, 5, time.Minute); err != nil {
		return nil, false, "", err
	}

	// 5. Verify challenge whenever provided.
	if challengeID != "" {
		if err := s.d.Challenges.Verify(challengeID, in.CaptchaAnswer, in.PoWNonce); err != nil {
			return nil, false, "", err
		}
	}

	// 6. Look up user and verify Argon2id password hash.
	user, err := s.d.Repo.GetUserByUsernameLower(ctx, usernameLower)
	if err != nil {
		if appErr, ok := domain.AsAppError(err); ok && appErr.Code == domain.CodeNotFound {
			if dummy := getDummyArgonHash(); dummy != "" {
				_, _ = security.VerifyAuthVerifier(authVerifier, dummy)
			}
			s.d.LoginGuard.RecordFailure(usernameLower)
			return nil, false, "", domain.NewAppError(http.StatusUnauthorized, domain.CodeInvalidCredentials, "用户名或密码错误")
		}
		return nil, false, "", err
	}

	valid, verifyErr := security.VerifyAuthVerifier(authVerifier, user.PasswordHash)
	if verifyErr != nil || !valid {
		s.d.LoginGuard.RecordFailure(usernameLower)
		return nil, false, "", domain.NewAppError(http.StatusUnauthorized, domain.CodeInvalidCredentials, "用户名或密码错误")
	}

	nowMs := s.d.Clock.NowMs()

	// 7. Check user ban status with lazy expiry unban.
	if user.Status == domain.UserStatusBanned {
		if user.BannedUntilMs != nil && *user.BannedUntilMs <= nowMs {
			if _, clearErr := s.d.Repo.ClearExpiredBan(ctx, user.ID, nowMs); clearErr != nil {
				return nil, false, "", clearErr
			}
			s.d.BannedUsers.Unban(user.ID)
			user.Status = domain.UserStatusActive
			user.BanReason = nil
			user.BannedUntilMs = nil
			user.BannedBy = nil
		} else {
			reason := derefString(user.BanReason)
			s.d.BannedUsers.SetBanned(user.ID, reason, user.BannedUntilMs)
			return nil, false, "", errUserBanned(reason, user.BannedUntilMs)
		}
	}

	// 8. Login succeeded: reset failure guard, issue session, check backup existence.
	s.d.LoginGuard.RecordSuccess(usernameLower)

	rawToken, err := s.issueSession(ctx, user.ID, in.IP, in.UserAgent, nowMs)
	if err != nil {
		return nil, false, "", err
	}

	hasBackup, err := s.d.Repo.HasUserKeyBackup(ctx, user.ID)
	if err != nil {
		return nil, false, "", err
	}

	return user, hasBackup, rawToken, nil
}

// AuthenticateSession validates a raw session token using the hot cache + SQLite fallback,
// enforces sliding and absolute expiry, verifies ban state (with lazy unban), and returns the user.
func (s *AuthService) AuthenticateSession(ctx context.Context, rawToken string) (*domain.User, *domain.Session, error) {
	if strings.TrimSpace(rawToken) == "" {
		return nil, nil, domain.ErrUnauthorized("未登录或会话已失效")
	}

	tokenHash := security.HashToken(rawToken)
	hashHex := cache.TokenHashHex(tokenHash)

	sess, hit := s.d.Sessions.Get(hashHex)
	if !hit {
		var err error
		sess, err = s.d.Repo.GetSessionByHash(ctx, tokenHash)
		if err != nil {
			if appErr, ok := domain.AsAppError(err); ok && appErr.Code == domain.CodeNotFound {
				return nil, nil, domain.ErrUnauthorized("未登录或会话已失效")
			}
			return nil, nil, err
		}
		s.d.Sessions.Set(hashHex, sess)
	}

	nowMs := s.d.Clock.NowMs()
	maxExpiresMs := sess.CreatedAtMs + int64(s.d.Cfg.SessionMaxDays)*millisPerDay
	if sess.ExpiresAtMs <= nowMs || nowMs >= maxExpiresMs {
		s.d.Sessions.DeleteByTokenHash(hashHex)
		_ = s.d.Repo.DeleteSessionByHash(ctx, tokenHash)
		return nil, nil, domain.ErrUnauthorized("会话已过期，请重新登录")
	}

	// Sliding session renewal capped at SessionMaxDays from CreatedAtMs.
	if nowMs-sess.LastActiveMs >= sessionTouchIntervalMs {
		newExpires := nowMs + int64(s.d.Cfg.SessionTTLDays)*millisPerDay
		if newExpires > maxExpiresMs {
			newExpires = maxExpiresMs
		}
		sess.LastActiveMs = nowMs
		sess.ExpiresAtMs = newExpires
		_ = s.d.Repo.TouchSession(ctx, tokenHash, nowMs, newExpires)
		s.d.Sessions.Set(hashHex, sess)
	}

	// Fast-path ban check via in-memory cache.
	if err := s.EnsureUserNotBanned(ctx, sess.UserID); err != nil {
		return nil, nil, err
	}

	user, err := s.d.Repo.GetUserByID(ctx, sess.UserID)
	if err != nil {
		if appErr, ok := domain.AsAppError(err); ok && appErr.Code == domain.CodeNotFound {
			s.d.Sessions.DeleteByTokenHash(hashHex)
			return nil, nil, domain.ErrUnauthorized("用户不存在")
		}
		return nil, nil, err
	}

	// Double-check DB ban status in case of external/restart divergence.
	if user.Status == domain.UserStatusBanned {
		if user.BannedUntilMs != nil && *user.BannedUntilMs <= nowMs {
			if _, clearErr := s.d.Repo.ClearExpiredBan(ctx, user.ID, nowMs); clearErr != nil {
				return nil, nil, clearErr
			}
			s.d.BannedUsers.Unban(user.ID)
			user.Status = domain.UserStatusActive
			user.BanReason = nil
			user.BannedUntilMs = nil
			user.BannedBy = nil
		} else {
			reason := derefString(user.BanReason)
			s.d.BannedUsers.SetBanned(user.ID, reason, user.BannedUntilMs)
			return nil, nil, errUserBanned(reason, user.BannedUntilMs)
		}
	}

	return user, sess, nil
}

// EnsureUserNotBanned checks the in-memory BannedUserCache and performs lazy DB unban when a timed ban has expired.
func (s *AuthService) EnsureUserNotBanned(ctx context.Context, userID string) error {
	nowMs := s.d.Clock.NowMs()
	banned, entry, expired := s.d.BannedUsers.IsBanned(userID, nowMs)
	if expired {
		if _, err := s.d.Repo.ClearExpiredBan(ctx, userID, nowMs); err != nil {
			return err
		}
		s.d.BannedUsers.Unban(userID)
		return nil
	}
	if banned {
		return errUserBanned(entry.Reason, entry.UntilMs)
	}
	return nil
}

// Logout deletes a session from both SQLite and the in-memory SessionCache.
func (s *AuthService) Logout(ctx context.Context, rawToken string) error {
	if strings.TrimSpace(rawToken) == "" {
		return nil
	}
	tokenHash := security.HashToken(rawToken)
	hashHex := cache.TokenHashHex(tokenHash)
	s.d.Sessions.DeleteByTokenHash(hashHex)
	return s.d.Repo.DeleteSessionByHash(ctx, tokenHash)
}

// GetMe fetches backup presence for an already-authenticated user.
func (s *AuthService) GetMe(ctx context.Context, user *domain.User) (bool, error) {
	return s.d.Repo.HasUserKeyBackup(ctx, user.ID)
}

// EnsureBootstrapAdmin idempotently creates the initial super_admin account using CLI-compatible
// client pre-derivation + server Argon2id hashing. Existing users are never overwritten.
func (s *AuthService) EnsureBootstrapAdmin(ctx context.Context, username, password string) (*domain.User, bool, error) {
	username = strings.TrimSpace(username)
	if !usernameRegex.MatchString(username) {
		return nil, false, domain.ErrInvalidArgument("超管用户名须为 3~32 位字母、数字、下划线或连字符")
	}
	if len(password) < 8 || len(password) > 128 {
		return nil, false, domain.ErrInvalidArgument("超管密码长度须为 8~128 个字符")
	}

	usernameLower := strings.ToLower(username)
	existing, err := s.d.Repo.GetUserByUsernameLower(ctx, usernameLower)
	if err == nil {
		return existing, false, nil
	}
	if appErr, ok := domain.AsAppError(err); !ok || appErr.Code != domain.CodeNotFound {
		return nil, false, err
	}

	authSalt, err := security.GenerateRandomBytes(authSaltBytes)
	if err != nil {
		return nil, false, domain.ErrInternal(err)
	}
	verifier := security.DeriveClientAuthVerifierForCLI(password, authSalt)
	passwordHash, err := security.HashAuthVerifier(verifier)
	if err != nil {
		return nil, false, domain.ErrInternal(err)
	}

	uid, err := uuid.NewV7()
	if err != nil {
		return nil, false, domain.ErrInternal(err)
	}
	nowMs := s.d.Clock.NowMs()

	admin := &domain.User{
		ID:             uid.String(),
		Username:       username,
		UsernameLower:  usernameLower,
		DisplayName:    username,
		AuthSalt:       authSalt,
		PasswordHash:   passwordHash,
		SystemRole:     domain.RoleSuperAdmin,
		KeyInitialized: false,
		Status:         domain.UserStatusActive,
		CreatedAtMs:    nowMs,
		UpdatedAtMs:    nowMs,
	}
	if err := s.d.Repo.CreateUser(ctx, admin); err != nil {
		// Handle concurrent race cleanly.
		if appErr, ok := domain.AsAppError(err); ok && appErr.Code == domain.CodeDuplicateUsername {
			again, getErr := s.d.Repo.GetUserByUsernameLower(ctx, usernameLower)
			if getErr == nil {
				return again, false, nil
			}
		}
		return nil, false, err
	}
	return admin, true, nil
}

func (s *AuthService) issueSession(ctx context.Context, userID, ip, userAgent string, nowMs int64) (string, error) {
	rawToken, tokenHash, err := security.GenerateToken()
	if err != nil {
		return "", domain.ErrInternal(err)
	}
	if len(userAgent) > 512 {
		userAgent = userAgent[:512]
	}
	ttlMs := int64(s.d.Cfg.SessionTTLDays) * millisPerDay
	sess := &domain.Session{
		TokenHash:    tokenHash,
		UserID:       userID,
		IP:           ip,
		UserAgent:    userAgent,
		ExpiresAtMs:  nowMs + ttlMs,
		CreatedAtMs:  nowMs,
		LastActiveMs: nowMs,
	}
	if err := s.d.Repo.CreateSession(ctx, sess); err != nil {
		return "", err
	}
	s.d.Sessions.Set(cache.TokenHashHex(tokenHash), sess)
	return rawToken, nil
}
