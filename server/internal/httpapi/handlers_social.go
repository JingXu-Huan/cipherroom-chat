package httpapi

import (
	"net/http"

	"chat-server/internal/service"
)

func (s *server) handleUserLookup(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	username := r.URL.Query().Get("username")
	found, err := s.app.Friend.LookupUserByUsername(r.Context(), user, username)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user": found,
	})
}

func (s *server) handleSendFriendRequest(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	var req struct {
		ToUserID string `json:"to_user_id"`
		Note     string `json:"note"`
	}
	if err := decodeJSON(r, &req, false); err != nil {
		writeError(w, err)
		return
	}
	created, err := s.app.Friend.SendFriendRequest(r.Context(), user, req.ToUserID, req.Note)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"request": created,
	})
}

func (s *server) handleListFriendRequests(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	incoming, outgoing, err := s.app.Friend.ListFriendRequests(r.Context(), user)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"incoming": incoming,
		"outgoing": outgoing,
	})
}

func (s *server) handleRespondFriendRequest(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	reqID := r.PathValue("id")
	var req struct {
		Action string `json:"action"`
	}
	if err := decodeJSON(r, &req, false); err != nil {
		writeError(w, err)
		return
	}
	updated, convID, err := s.app.Friend.RespondFriendRequest(r.Context(), user, reqID, req.Action)
	if err != nil {
		writeError(w, err)
		return
	}
	resp := map[string]any{
		"request": updated,
	}
	if convID != "" {
		resp["conversation_id"] = convID
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleListFriends(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	friends, err := s.app.Friend.ListFriends(r.Context(), user)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"friends": friends,
	})
}

func (s *server) handleRemoveFriend(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	friendID := r.PathValue("friend_id")
	if err := s.app.Friend.RemoveFriend(r.Context(), user, friendID); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *server) handleSetFriendRemark(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	friendID := r.PathValue("friend_id")
	var req struct {
		Remark string `json:"remark"`
	}
	if err := decodeJSON(r, &req, false); err != nil {
		writeError(w, err)
		return
	}
	remark, err := s.app.Friend.SetFriendRemark(r.Context(), user, friendID, req.Remark)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"remark": remark})
}

func (s *server) handleCreateGroup(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	var req service.CreateGroupInput
	if err := decodeJSON(r, &req, false); err != nil {
		writeError(w, err)
		return
	}
	detail, err := s.app.Group.CreateGroup(r.Context(), user, req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"group": detail,
	})
}

func (s *server) handleGetGroupDetail(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	groupID := r.PathValue("id")
	detail, err := s.app.Group.GetGroupDetail(r.Context(), groupID, user)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"group": detail,
	})
}

func (s *server) handleUpdateGroup(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	groupID := r.PathValue("id")
	var req service.UpdateGroupInput
	if err := decodeJSON(r, &req, false); err != nil {
		writeError(w, err)
		return
	}
	detail, err := s.app.Group.UpdateGroup(r.Context(), groupID, user, req)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"group": detail,
	})
}

func (s *server) handleJoinGroup(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	groupID := r.PathValue("id")
	var req struct {
		Note string `json:"note"`
	}
	if err := decodeJSON(r, &req, true); err != nil {
		writeError(w, err)
		return
	}
	res, err := s.app.Group.JoinGroup(r.Context(), groupID, user, req.Note)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *server) handleListGroupJoinRequests(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	groupID := r.PathValue("id")
	reqs, err := s.app.Group.ListJoinRequests(r.Context(), groupID, user)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"requests": reqs,
	})
}

func (s *server) handleReviewGroupJoinRequest(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	groupID := r.PathValue("id")
	reqID := r.PathValue("req_id")
	var req struct {
		Action string `json:"action"`
	}
	if err := decodeJSON(r, &req, false); err != nil {
		writeError(w, err)
		return
	}
	updated, err := s.app.Group.ReviewJoinRequest(r.Context(), groupID, reqID, user, req.Action)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"request": updated,
	})
}

func (s *server) handleInviteGroupMembers(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	groupID := r.PathValue("id")
	var req struct {
		UserIDs []string `json:"user_ids"`
	}
	if err := decodeJSON(r, &req, false); err != nil {
		writeError(w, err)
		return
	}
	added, err := s.app.Group.InviteMembers(r.Context(), groupID, user, req.UserIDs)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"added_user_ids": added,
	})
}

func (s *server) handleUpdateGroupMemberRole(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	groupID := r.PathValue("id")
	targetID := r.PathValue("user_id")
	var req struct {
		Role string `json:"role"`
	}
	if err := decodeJSON(r, &req, false); err != nil {
		writeError(w, err)
		return
	}
	if err := s.app.Group.UpdateMemberRole(r.Context(), groupID, user, targetID, req.Role); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *server) handleRemoveOrLeaveGroupMember(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	groupID := r.PathValue("id")
	targetID := r.PathValue("user_id")
	if err := s.app.Group.RemoveOrLeaveMember(r.Context(), groupID, user, targetID); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *server) handleTransferGroupOwner(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	groupID := r.PathValue("id")
	var req struct {
		NewOwnerID string `json:"new_owner_id"`
	}
	if err := decodeJSON(r, &req, false); err != nil {
		writeError(w, err)
		return
	}
	if err := s.app.Group.TransferOwner(r.Context(), groupID, user, req.NewOwnerID); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *server) handleDisbandGroup(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	groupID := r.PathValue("id")
	if err := s.app.Group.DisbandGroup(r.Context(), groupID, user); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *server) handleRotateGroupKeys(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	groupID := r.PathValue("id")
	var req struct {
		ExpectedEpoch int                          `json:"expected_epoch"`
		Envelopes     []service.GroupEnvelopeInput `json:"envelopes"`
	}
	if err := decodeJSON(r, &req, false); err != nil {
		writeError(w, err)
		return
	}
	res, err := s.app.Group.RotateGroupKeys(r.Context(), groupID, user, req.ExpectedEpoch, req.Envelopes)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *server) handleListGroupKeyEnvelopes(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r.Context())
	groupID := r.PathValue("id")
	afterEpoch, err := parseIntQuery(r, "after_epoch", 0)
	if err != nil {
		writeError(w, err)
		return
	}
	envs, err := s.app.Group.ListMyGroupKeyEnvelopes(r.Context(), groupID, user, afterEpoch)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"envelopes": envs,
	})
}
