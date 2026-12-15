package httpapi

import (
	"net/http"
	"strings"

	"github.com/coder/websocket"

	"chat-server/internal/domain"
	"chat-server/internal/service"
)

func (s *server) handleListConversations(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	res, err := s.app.Chat.ListConversations(r.Context(), user.ID)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *server) handleListMessages(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	convID := r.PathValue("id")

	beforeSeq, err := parseInt64Query(r, "before_seq", 0)
	if err != nil {
		writeError(w, err)
		return
	}
	afterSeq, err := parseInt64Query(r, "after_seq", 0)
	if err != nil {
		writeError(w, err)
		return
	}
	limit, err := parseIntQuery(r, "limit", 50)
	if err != nil {
		writeError(w, err)
		return
	}

	res, err := s.app.Chat.ListMessages(r.Context(), user.ID, convID, beforeSeq, afterSeq, limit)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *server) handleSendMessage(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	convID := r.PathValue("id")
	var req service.SendMessageInput
	if err := decodeJSON(r, &req, false); err != nil {
		writeError(w, err)
		return
	}
	msg, err := s.app.Chat.SendMessage(r.Context(), user, convID, req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"message": msg,
	})
}

func (s *server) handleRecallMessage(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	convID := r.PathValue("id")
	msgID := r.PathValue("msg_id")
	var body map[string]any
	if err := decodeJSON(r, &body, true); err != nil {
		writeError(w, err)
		return
	}
	res, err := s.app.Chat.RecallMessage(r.Context(), user, convID, msgID)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *server) handleMarkRead(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	convID := r.PathValue("id")
	var req struct {
		LastReadSeq int64 `json:"last_read_seq"`
	}
	if err := decodeJSON(r, &req, false); err != nil {
		writeError(w, err)
		return
	}
	res, err := s.app.Chat.MarkRead(r.Context(), user.ID, convID, req.LastReadSeq)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *server) handleGetMessageReaders(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	convID := r.PathValue("id")
	msgID := r.PathValue("msg_id")
	res, err := s.app.Chat.GetMessageReaders(r.Context(), user.ID, convID, msgID)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *server) handleSyncEvents(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	afterEventID, err := parseInt64Query(r, "after_event_id", 0)
	if err != nil {
		writeError(w, err)
		return
	}
	limit, err := parseIntQuery(r, "limit", 200)
	if err != nil {
		writeError(w, err)
		return
	}
	res, err := s.app.Chat.SyncEvents(r.Context(), user.ID, afterEventID, limit)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *server) handleIssueWSTicket(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	var body map[string]any
	if err := decodeJSON(r, &body, true); err != nil {
		writeError(w, err)
		return
	}
	res, err := s.app.Chat.IssueWSTicket(r.Context(), user.ID)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *server) handleWSUpgrade(w http.ResponseWriter, r *http.Request) {
	// Origin has already been strictly validated by apiSecurityMiddleware whenever present.
	ticket := strings.TrimSpace(r.URL.Query().Get("ticket"))
	if ticket == "" {
		writeError(w, domain.ErrUnauthorized("缺少 WebSocket 一次性票据"))
		return
	}

	userID, ok := s.app.Tickets.Consume(ticket)
	if !ok {
		writeError(w, domain.ErrUnauthorized("WebSocket 票据无效或已过期"))
		return
	}

	// Re-check banned user cache & DB state right before upgrading the socket.
	if err := s.app.Auth.EnsureUserNotBanned(r.Context(), userID); err != nil {
		writeError(w, err)
		return
	}
	u, err := s.app.Repo.GetUserByID(r.Context(), userID)
	if err != nil {
		writeError(w, domain.ErrUnauthorized("用户状态异常"))
		return
	}
	if u.Status == domain.UserStatusBanned {
		nowMs := s.app.Clock.NowMs()
		if u.BannedUntilMs != nil && *u.BannedUntilMs <= nowMs {
			_, _ = s.app.Repo.ClearExpiredBan(r.Context(), u.ID, nowMs)
			s.app.BannedUsers.Unban(u.ID)
		} else {
			reason := ""
			if u.BanReason != nil {
				reason = *u.BanReason
			}
			s.app.BannedUsers.SetBanned(u.ID, reason, u.BannedUntilMs)
			writeError(w, domain.NewAppError(http.StatusForbidden, domain.CodeUserBanned, "账号已被封禁").WithDetails(map[string]any{
				"ban_reason":      reason,
				"banned_until_ms": u.BannedUntilMs,
			}))
			return
		}
	}

	// Safe to skip coder/websocket's host-only check because apiSecurityMiddleware
	// strictly enforces exact scheme+host+port Origin allowlist / same-origin validation.
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
	})
	if err != nil {
		return
	}

	s.app.Hub.ServeWS(r.Context(), conn, userID)
}
