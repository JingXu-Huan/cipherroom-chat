package httpapi

import (
	"net/http"
)

func (s *server) handleAdminListUsers(w http.ResponseWriter, r *http.Request) {
	admin := userFromContext(r.Context())
	q := r.URL.Query().Get("q")
	status := r.URL.Query().Get("status")
	page, err := parseIntQuery(r, "page", 1)
	if err != nil {
		writeError(w, err)
		return
	}
	pageSize, err := parseIntQuery(r, "page_size", 20)
	if err != nil {
		writeError(w, err)
		return
	}

	res, err := s.app.Admin.ListUsers(r.Context(), admin, q, status, page, pageSize)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *server) handleAdminBanUser(w http.ResponseWriter, r *http.Request) {
	admin := userFromContext(r.Context())
	targetID := r.PathValue("id")
	var req struct {
		Reason          string `json:"reason"`
		DurationMinutes int    `json:"duration_minutes"`
	}
	if err := decodeJSON(r, &req, false); err != nil {
		writeError(w, err)
		return
	}
	dto, err := s.app.Admin.BanUser(r.Context(), admin, targetID, req.Reason, req.DurationMinutes)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user": dto,
	})
}

func (s *server) handleAdminUnbanUser(w http.ResponseWriter, r *http.Request) {
	admin := userFromContext(r.Context())
	targetID := r.PathValue("id")
	var req struct {
		Reason string `json:"reason"`
	}
	if err := decodeJSON(r, &req, true); err != nil {
		writeError(w, err)
		return
	}
	dto, err := s.app.Admin.UnbanUser(r.Context(), admin, targetID, req.Reason)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user": dto,
	})
}

func (s *server) handleAdminListGroups(w http.ResponseWriter, r *http.Request) {
	admin := userFromContext(r.Context())
	q := r.URL.Query().Get("q")
	status := r.URL.Query().Get("status")
	page, err := parseIntQuery(r, "page", 1)
	if err != nil {
		writeError(w, err)
		return
	}
	pageSize, err := parseIntQuery(r, "page_size", 20)
	if err != nil {
		writeError(w, err)
		return
	}

	res, err := s.app.Admin.ListGroups(r.Context(), admin, q, status, page, pageSize)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *server) handleAdminBanGroup(w http.ResponseWriter, r *http.Request) {
	admin := userFromContext(r.Context())
	groupID := r.PathValue("id")
	var req struct {
		Reason string `json:"reason"`
	}
	if err := decodeJSON(r, &req, false); err != nil {
		writeError(w, err)
		return
	}
	dto, err := s.app.Admin.BanGroup(r.Context(), admin, groupID, req.Reason)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"group": dto,
	})
}

func (s *server) handleAdminUnbanGroup(w http.ResponseWriter, r *http.Request) {
	admin := userFromContext(r.Context())
	groupID := r.PathValue("id")
	var req struct {
		Reason string `json:"reason"`
	}
	if err := decodeJSON(r, &req, true); err != nil {
		writeError(w, err)
		return
	}
	dto, err := s.app.Admin.UnbanGroup(r.Context(), admin, groupID, req.Reason)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"group": dto,
	})
}

func (s *server) handleAdminListAuditLogs(w http.ResponseWriter, r *http.Request) {
	admin := userFromContext(r.Context())
	page, err := parseIntQuery(r, "page", 1)
	if err != nil {
		writeError(w, err)
		return
	}
	pageSize, err := parseIntQuery(r, "page_size", 50)
	if err != nil {
		writeError(w, err)
		return
	}

	res, err := s.app.Admin.ListAuditLogs(r.Context(), admin, page, pageSize)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}
