package httpapi

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"chat-server/internal/config"
	"chat-server/internal/domain"
	"chat-server/internal/service"
)

const (
	// SessionCookieName is the HttpOnly session cookie specified in api-contract.md.
	SessionCookieName = "chat_session"
	// MaxRequestBodyBytes bounds all JSON API request bodies to prevent memory DoS.
	MaxRequestBodyBytes int64 = 1 << 20 // 1 MiB
)

type ctxKey int

const (
	ctxKeyUser ctxKey = iota + 1
	ctxKeySession
)

func userFromContext(ctx context.Context) *domain.User {
	u, _ := ctx.Value(ctxKeyUser).(*domain.User)
	return u
}

func sessionFromContext(ctx context.Context) *domain.Session {
	s, _ := ctx.Value(ctxKeySession).(*domain.Session)
	return s
}

// statusResponseWriter records HTTP status codes while preserving http.Hijacker,
// http.Flusher, and http.ResponseController Unwrap() for WebSocket upgrades.
type statusResponseWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusResponseWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *statusResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("httpapi: underlying ResponseWriter does not support Hijack")
	}
	return hj.Hijack()
}

func (w *statusResponseWriter) Flush() {
	if fl, ok := w.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func securityHeadersMiddleware(next http.Handler) http.Handler {
	const csp = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; worker-src 'self' blob:; font-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", csp)
		next.ServeHTTP(w, r)
	})
}

func recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				// Log only method, path (never query string/cookies/body), and sanitized panic value.
				log.Printf("ERROR panic recovered: method=%s path=%s err=%T", r.Method, r.URL.Path, rec)
				writeError(w, domain.ErrInternal(nil))
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func accessLogMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		srw := &statusResponseWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(srw, r)
		// Strictly omit query string (contains one-time WS ticket), headers, cookies, and bodies.
		log.Printf("HTTP %s %s status=%d duration_ms=%d ip=%s",
			r.Method,
			r.URL.Path,
			srw.status,
			time.Since(start).Milliseconds(),
			clientIP(r),
		)
	})
}

func apiSecurityMiddleware(cfg *config.Config, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		isAPI := r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/")
		if !isAPI {
			next.ServeHTTP(w, r)
			return
		}

		// 1. Validate Origin header whenever present.
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin != "" {
			if !isOriginAllowed(cfg, r, origin) {
				writeError(w, domain.ErrForbidden("请求来源 Origin 不在允许列表中"))
				return
			}
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Add("Vary", "Origin")
		}

		// 2. Handle CORS preflight cleanly.
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-Requested-With, Authorization")
			w.Header().Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		}

		// 3. Enforce CSRF custom header on all non-safe HTTP methods under /api/.
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if r.Header.Get("X-Requested-With") != "XMLHttpRequest" {
				writeError(w, domain.ErrForbidden("缺少合法的 CSRF 校验头 X-Requested-With: XMLHttpRequest"))
				return
			}
			// Bound request body size for all API write calls.
			r.Body = http.MaxBytesReader(w, r.Body, MaxRequestBodyBytes)
		}

		next.ServeHTTP(w, r)
	})
}

func isOriginAllowed(cfg *config.Config, r *http.Request, origin string) bool {
	if cfg != nil && cfg.IsOriginAllowed(origin) {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return false
	}
	return u.Host != "" && strings.EqualFold(u.Host, r.Host)
}

func extractSessionToken(r *http.Request) string {
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authHeader) > 7 && strings.EqualFold(authHeader[:7], "Bearer ") {
		if tok := strings.TrimSpace(authHeader[7:]); tok != "" {
			return tok
		}
	}
	if cookie, err := r.Cookie(SessionCookieName); err == nil {
		if tok := strings.TrimSpace(cookie.Value); tok != "" {
			return tok
		}
	}
	return ""
}

func requireAuth(app *service.App, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := extractSessionToken(r)
		if token == "" {
			writeError(w, domain.ErrUnauthorized("未登录或会话已失效"))
			return
		}
		user, sess, err := app.Auth.AuthenticateSession(r.Context(), token)
		if err != nil {
			writeError(w, err)
			return
		}
		ctx := context.WithValue(r.Context(), ctxKeyUser, user)
		ctx = context.WithValue(ctx, ctxKeySession, sess)
		next.ServeHTTP(w, r.WithContext(ctx))
	}
}

func requireSuperAdmin(app *service.App, next http.HandlerFunc) http.HandlerFunc {
	return requireAuth(app, func(w http.ResponseWriter, r *http.Request) {
		user := userFromContext(r.Context())
		if user == nil || user.SystemRole != domain.RoleSuperAdmin {
			writeError(w, domain.ErrForbidden("需要超级管理员权限"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func setSessionCookie(w http.ResponseWriter, cfg *config.Config, rawToken string) {
	maxAgeSec := config.DefaultSessionMaxDays * 24 * 3600
	secure := false
	if cfg != nil {
		maxAgeSec = cfg.SessionMaxDays * 24 * 3600
		secure = cfg.CookieSecure
	}
	sameSite := http.SameSiteLaxMode
	if secure {
		sameSite = http.SameSiteNoneMode
	}
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    rawToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: sameSite,
		MaxAge:   maxAgeSec,
	})
}

func clearSessionCookie(w http.ResponseWriter, cfg *config.Config) {
	secure := false
	if cfg != nil {
		secure = cfg.CookieSecure
	}
	sameSite := http.SameSiteLaxMode
	if secure {
		sameSite = http.SameSiteNoneMode
	}
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: sameSite,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
	})
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	if addr := strings.TrimSpace(r.RemoteAddr); addr != "" {
		return addr
	}
	return "unknown"
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"data": data,
	})
}

func writeNotFoundJSON(w http.ResponseWriter) {
	writeError(w, domain.ErrNotFound("请求的接口不存在"))
}

func writeError(w http.ResponseWriter, err error) {
	if err == nil {
		return
	}
	var maxBytesErr *http.MaxBytesError
	if errors.As(err, &maxBytesErr) {
		err = domain.NewAppError(http.StatusRequestEntityTooLarge, domain.CodeMessageTooLarge, "请求体超过大小限制")
	}

	appErr, ok := domain.AsAppError(err)
	if !ok {
		log.Printf("ERROR unhandled internal error: %T", err)
		appErr = domain.ErrInternal(nil)
	}

	status := appErr.Status
	if status <= 0 {
		status = http.StatusInternalServerError
	}
	if status == http.StatusTooManyRequests && appErr.Details != nil {
		if sec, ok := appErr.Details["retry_after_sec"]; ok {
			w.Header().Set("Retry-After", fmt.Sprint(sec))
		}
	}

	payload := map[string]any{
		"code":    appErr.Code,
		"message": appErr.Message,
	}
	if len(appErr.Details) > 0 {
		payload["details"] = appErr.Details
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": payload,
	})
}

func decodeJSON(r *http.Request, dst any, allowEmpty bool) error {
	if r.Body == nil {
		if allowEmpty {
			return nil
		}
		return domain.ErrInvalidArgument("请求体不能为空")
	}
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) && allowEmpty {
			return nil
		}
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			return maxBytesErr
		}
		return domain.ErrInvalidArgument("请求 JSON 格式无效")
	}
	// Reject unexpected trailing JSON tokens.
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return domain.ErrInvalidArgument("请求体包含多余的数据")
	}
	return nil
}

func parseIntQuery(r *http.Request, name string, defaultVal int) (int, error) {
	raw := strings.TrimSpace(r.URL.Query().Get(name))
	if raw == "" {
		return defaultVal, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return 0, domain.ErrInvalidArgument("查询参数 " + name + " 必须为整数")
	}
	return v, nil
}

func parseInt64Query(r *http.Request, name string, defaultVal int64) (int64, error) {
	raw := strings.TrimSpace(r.URL.Query().Get(name))
	if raw == "" {
		return defaultVal, nil
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, domain.ErrInvalidArgument("查询参数 " + name + " 必须为整数")
	}
	return v, nil
}
