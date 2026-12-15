package service

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"chat-server/internal/cache"
	"chat-server/internal/config"
	"chat-server/internal/domain"
	"chat-server/internal/repo"
	"chat-server/internal/security"
	"chat-server/internal/ws"
)

const defaultCleanupInterval = 5 * time.Minute

// RateLimitConfig controls optional rate limit scaling (e.g., for high-volume integration tests).
type RateLimitConfig struct {
	Multiplier int
	Disabled   bool
}

// Deps aggregates all shared infrastructure dependencies for the service layer.
type Deps struct {
	Repo         *repo.Repository
	Cfg          *config.Config
	Clock        domain.Clock
	Limiter      *security.RateLimiter
	Challenges   *security.ChallengeStore
	LoginGuard   *security.LoginGuard
	Sessions     *cache.SessionCache
	BannedUsers  *cache.BannedUserCache
	BannedGroups *cache.BannedGroupCache
	Tickets      *cache.TicketStore
	Hub          *ws.Hub
	RateLimit    RateLimitConfig
}

// App wires together all business services and exposes shared runtime components.
type App struct {
	Deps

	Auth   *AuthService
	Key    *KeyService
	Friend *FriendService
	Group  *GroupService
	Chat   *ChatService
	Admin  *AdminService
}

// NewApp constructs the full service graph from Deps.
func NewApp(deps Deps) *App {
	if deps.Clock == nil {
		deps.Clock = domain.SystemClock{}
	}
	if deps.Limiter == nil {
		deps.Limiter = security.NewRateLimiter(deps.Clock)
	}
	if deps.Challenges == nil {
		powDiff := 0
		if deps.Cfg != nil {
			powDiff = deps.Cfg.EffectivePoWDifficulty()
		}
		deps.Challenges = security.NewChallengeStore(powDiff, deps.Clock)
	}
	if deps.LoginGuard == nil {
		deps.LoginGuard = security.NewLoginGuard(deps.Clock)
	}
	if deps.Sessions == nil {
		deps.Sessions = cache.NewSessionCache()
	}
	if deps.BannedUsers == nil {
		deps.BannedUsers = cache.NewBannedUserCache()
	}
	if deps.BannedGroups == nil {
		deps.BannedGroups = cache.NewBannedGroupCache()
	}
	if deps.Tickets == nil {
		deps.Tickets = cache.NewTicketStore(deps.Clock)
	}
	if deps.Hub == nil {
		deps.Hub = ws.NewHub(deps.Clock)
	}

	app := &App{Deps: deps}
	app.Auth = &AuthService{d: &app.Deps}
	app.Key = &KeyService{d: &app.Deps}
	app.Friend = &FriendService{d: &app.Deps, auth: app.Auth}
	app.Group = &GroupService{d: &app.Deps, auth: app.Auth}
	app.Chat = &ChatService{d: &app.Deps, auth: app.Auth}
	app.Admin = &AdminService{d: &app.Deps}
	return app
}

// BootstrapCaches warms the in-memory banned user and banned group caches from SQLite
// and binds the WebSocket Hub's read.ack callback to ChatService.MarkRead.
func (a *App) BootstrapCaches(ctx context.Context) error {
	bannedUsers, err := a.Repo.ListAllBannedUsers(ctx)
	if err != nil {
		return fmt.Errorf("bootstrap banned users cache: %w", err)
	}
	userEntries := make(map[string]cache.BanEntry, len(bannedUsers))
	for _, u := range bannedUsers {
		userEntries[u.ID] = cache.BanEntry{
			Reason:  derefString(u.BanReason),
			UntilMs: u.BannedUntilMs,
		}
	}
	a.BannedUsers.Load(userEntries)

	bannedGroups, err := a.Repo.ListAllBannedGroups(ctx)
	if err != nil {
		return fmt.Errorf("bootstrap banned groups cache: %w", err)
	}
	groupEntries := make(map[string]string, len(bannedGroups))
	for _, g := range bannedGroups {
		groupEntries[g.ConversationID] = derefString(g.BanReason)
	}
	a.BannedGroups.Load(groupEntries)

	a.Hub.SetOnReadAck(func(cbCtx context.Context, userID, conversationID string, lastReadSeq int64) {
		if err := a.Auth.EnsureUserNotBanned(cbCtx, userID); err != nil {
			return
		}
		_, _ = a.Chat.MarkRead(cbCtx, userID, conversationID, lastReadSeq)
	})

	return nil
}

// StartCleanupLoops spawns background TTL eviction loops for all in-memory stores and expired DB sessions.
func (a *App) StartCleanupLoops(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = defaultCleanupInterval
	}
	a.Limiter.StartCleanup(ctx, interval)
	a.Challenges.StartCleanup(ctx, interval)
	a.LoginGuard.StartCleanup(ctx, interval)

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				nowMs := a.Clock.NowMs()
				a.Sessions.Cleanup(nowMs)
				a.Tickets.Cleanup(nowMs)
				dbCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				_, _ = a.Repo.DeleteExpiredSessions(dbCtx, nowMs)
				cancel()
			}
		}
	}()
}

func (d *Deps) allowRate(key string, limit int, window time.Duration) error {
	if d.Limiter == nil || d.RateLimit.Disabled {
		return nil
	}
	mult := d.RateLimit.Multiplier
	if mult < 1 {
		mult = 1
	}
	allowed, retryAfter := d.Limiter.Allow(key, limit*mult, window)
	if !allowed {
		return domain.NewAppError(http.StatusTooManyRequests, domain.CodeRateLimited, "操作过于频繁，请稍后重试").
			WithDetails(map[string]any{
				"retry_after_sec": retryAfter,
			})
	}
	return nil
}

func errUserBanned(reason string, untilMs *int64) *domain.AppError {
	return domain.NewAppError(http.StatusForbidden, domain.CodeUserBanned, "账号已被封禁").
		WithDetails(map[string]any{
			"ban_reason":      reason,
			"banned_until_ms": untilMs,
		})
}

func errGroupBanned(reason string) *domain.AppError {
	return domain.NewAppError(http.StatusForbidden, domain.CodeGroupBanned, "群组已被封禁").
		WithDetails(map[string]any{
			"ban_reason": reason,
		})
}

func errKeyNotInitialized() *domain.AppError {
	return domain.NewAppError(http.StatusForbidden, domain.CodeKeyNotInitialized, "请先完成端到端加密密钥初始化")
}

func requireKeyInitialized(u *domain.User) error {
	if u == nil || !u.KeyInitialized {
		return errKeyNotInitialized()
	}
	return nil
}

func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func decodeBase64Strict(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, domain.ErrInvalidArgument("缺少 Base64 编码字段")
	}
	b, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return nil, domain.ErrInvalidArgument("无效的 Base64 编码")
	}
	return b, nil
}

func runeLen(s string) int {
	return utf8.RuneCountInString(s)
}
