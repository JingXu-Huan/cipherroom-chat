package httpapi

import (
	"net/http"

	"chat-server/internal/service"
)

type server struct {
	app *service.App
}

// NewRouter constructs the complete HTTP + WebSocket handler with all security,
// CSRF, authentication, super-admin, API, and embedded SPA routes.
func NewRouter(app *service.App) http.Handler {
	s := &server{app: app}
	mux := http.NewServeMux()

	// Health probe & app update metadata
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	})
	mux.HandleFunc("GET /api/v1/app/version", s.handleAppVersion)
	mux.HandleFunc("GET /downloads/CipherRoom.apk", s.handleDownloadAPK)

	// 3.1 Auth & anti-scraping
	mux.HandleFunc("POST /api/v1/auth/challenge", s.handleAuthChallenge)
	mux.HandleFunc("POST /api/v1/auth/params", s.handleAuthParams)
	mux.HandleFunc("POST /api/v1/auth/register", s.handleAuthRegister)
	mux.HandleFunc("POST /api/v1/auth/login", s.handleAuthLogin)
	mux.HandleFunc("POST /api/v1/auth/logout", s.handleAuthLogout)
	mux.HandleFunc("GET /api/v1/auth/me", requireAuth(app, s.handleAuthMe))

	// 3.2 E2EE Keys & encrypted backup
	mux.HandleFunc("PUT /api/v1/keys/bootstrap", requireAuth(app, s.handleKeysBootstrap))
	mux.HandleFunc("GET /api/v1/keys/backup", requireAuth(app, s.handleKeysGetBackup))
	mux.HandleFunc("PUT /api/v1/keys/backup", requireAuth(app, s.handleKeysUpdateBackup))
	mux.HandleFunc("POST /api/v1/keys/bundles/batch", requireAuth(app, s.handleKeysBatchBundles))

	// 3.3 Friends & user lookup
	mux.HandleFunc("GET /api/v1/users/lookup", requireAuth(app, s.handleUserLookup))
	mux.HandleFunc("POST /api/v1/friends/requests", requireAuth(app, s.handleSendFriendRequest))
	mux.HandleFunc("GET /api/v1/friends/requests", requireAuth(app, s.handleListFriendRequests))
	mux.HandleFunc("POST /api/v1/friends/requests/{id}/respond", requireAuth(app, s.handleRespondFriendRequest))
	mux.HandleFunc("GET /api/v1/friends", requireAuth(app, s.handleListFriends))
	mux.HandleFunc("PUT /api/v1/friends/{friend_id}/remark", requireAuth(app, s.handleSetFriendRemark))
	mux.HandleFunc("DELETE /api/v1/friends/{friend_id}", requireAuth(app, s.handleRemoveFriend))

	// 3.4 Groups & epoch group keys
	mux.HandleFunc("POST /api/v1/groups", requireAuth(app, s.handleCreateGroup))
	mux.HandleFunc("GET /api/v1/groups/{id}", requireAuth(app, s.handleGetGroupDetail))
	mux.HandleFunc("PATCH /api/v1/groups/{id}", requireAuth(app, s.handleUpdateGroup))
	mux.HandleFunc("POST /api/v1/groups/{id}/join", requireAuth(app, s.handleJoinGroup))
	mux.HandleFunc("GET /api/v1/groups/{id}/join-requests", requireAuth(app, s.handleListGroupJoinRequests))
	mux.HandleFunc("POST /api/v1/groups/{id}/join-requests/{req_id}/review", requireAuth(app, s.handleReviewGroupJoinRequest))
	mux.HandleFunc("POST /api/v1/groups/{id}/invite", requireAuth(app, s.handleInviteGroupMembers))
	mux.HandleFunc("PATCH /api/v1/groups/{id}/members/{user_id}/role", requireAuth(app, s.handleUpdateGroupMemberRole))
	mux.HandleFunc("DELETE /api/v1/groups/{id}/members/{user_id}", requireAuth(app, s.handleRemoveOrLeaveGroupMember))
	mux.HandleFunc("POST /api/v1/groups/{id}/transfer-owner", requireAuth(app, s.handleTransferGroupOwner))
	mux.HandleFunc("DELETE /api/v1/groups/{id}", requireAuth(app, s.handleDisbandGroup))
	mux.HandleFunc("POST /api/v1/groups/{id}/keys/rotate", requireAuth(app, s.handleRotateGroupKeys))
	mux.HandleFunc("GET /api/v1/groups/{id}/keys/envelopes", requireAuth(app, s.handleListGroupKeyEnvelopes))

	// 3.5 Conversations, messages, read watermarks, recall, and offline sync
	mux.HandleFunc("GET /api/v1/conversations", requireAuth(app, s.handleListConversations))
	mux.HandleFunc("GET /api/v1/conversations/{id}/messages", requireAuth(app, s.handleListMessages))
	mux.HandleFunc("POST /api/v1/conversations/{id}/messages", requireAuth(app, s.handleSendMessage))
	mux.HandleFunc("POST /api/v1/conversations/{id}/messages/{msg_id}/recall", requireAuth(app, s.handleRecallMessage))
	mux.HandleFunc("POST /api/v1/conversations/{id}/read", requireAuth(app, s.handleMarkRead))
	mux.HandleFunc("GET /api/v1/conversations/{id}/messages/{msg_id}/readers", requireAuth(app, s.handleGetMessageReaders))
	mux.HandleFunc("GET /api/v1/sync", requireAuth(app, s.handleSyncEvents))

	// 3.6 Real-time WebSocket ticket & upgrade
	mux.HandleFunc("POST /api/v1/ws/ticket", requireAuth(app, s.handleIssueWSTicket))
	mux.HandleFunc("GET /api/v1/ws", s.handleWSUpgrade)

	// 3.6 Super admin governance
	mux.HandleFunc("GET /api/v1/admin/users", requireSuperAdmin(app, s.handleAdminListUsers))
	mux.HandleFunc("POST /api/v1/admin/users/{id}/ban", requireSuperAdmin(app, s.handleAdminBanUser))
	mux.HandleFunc("POST /api/v1/admin/users/{id}/unban", requireSuperAdmin(app, s.handleAdminUnbanUser))
	mux.HandleFunc("GET /api/v1/admin/groups", requireSuperAdmin(app, s.handleAdminListGroups))
	mux.HandleFunc("POST /api/v1/admin/groups/{id}/ban", requireSuperAdmin(app, s.handleAdminBanGroup))
	mux.HandleFunc("POST /api/v1/admin/groups/{id}/unban", requireSuperAdmin(app, s.handleAdminUnbanGroup))
	mux.HandleFunc("GET /api/v1/admin/audit-logs", requireSuperAdmin(app, s.handleAdminListAuditLogs))

	// Unmatched /api/* routes return JSON 404 (never SPA index.html)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeNotFoundJSON(w)
	})

	// Embedded frontend SPA static assets & fallback
	mux.Handle("/", newSPAHandler())

	// Middleware order (outer -> inner):
	// accessLog -> recover -> securityHeaders -> apiSecurity (Origin/CORS/CSRF/MaxBytes) -> mux
	var h http.Handler = mux
	h = apiSecurityMiddleware(app.Cfg, h)
	h = securityHeadersMiddleware(h)
	h = recoverMiddleware(h)
	h = accessLogMiddleware(h)
	return h
}
