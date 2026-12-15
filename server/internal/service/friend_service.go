package service

import (
	"context"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"chat-server/internal/domain"
)

// FriendService implements exact user lookup, friend requests, friendships, and direct chat creation.
type FriendService struct {
	d    *Deps
	auth *AuthService
}

// UserLookupDTO is the public profile returned by GET /api/v1/users/lookup.
type UserLookupDTO struct {
	ID             string `json:"id"`
	Username       string `json:"username"`
	DisplayName    string `json:"display_name"`
	Status         string `json:"status"`
	KeyInitialized bool   `json:"key_initialized"`
}

// LookupUserByUsername performs a rate-limited exact username lookup.
func (s *FriendService) LookupUserByUsername(ctx context.Context, actor *domain.User, username string) (*UserLookupDTO, error) {
	if err := requireKeyInitialized(actor); err != nil {
		return nil, err
	}
	if err := s.d.allowRate("lookup:user:"+actor.ID, 30, time.Minute); err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(username)
	if trimmed == "" {
		return nil, domain.ErrInvalidArgument("username 不能为空")
	}

	u, err := s.d.Repo.GetUserByUsernameLower(ctx, strings.ToLower(trimmed))
	if err != nil {
		return nil, err
	}
	// Resolve lazy ban expiration if needed so status is accurate.
	if u.Status == domain.UserStatusBanned && u.BannedUntilMs != nil && *u.BannedUntilMs <= s.d.Clock.NowMs() {
		if _, err := s.d.Repo.ClearExpiredBan(ctx, u.ID, s.d.Clock.NowMs()); err == nil {
			s.d.BannedUsers.Unban(u.ID)
			u.Status = domain.UserStatusActive
		}
	}

	return &UserLookupDTO{
		ID:             u.ID,
		Username:       u.Username,
		DisplayName:    u.DisplayName,
		Status:         u.Status,
		KeyInitialized: u.KeyInitialized,
	}, nil
}

// SendFriendRequest creates a pending friend request (or auto-accepts if the peer already sent one)
// and pushes real-time notifications via WebSocket Hub.
func (s *FriendService) SendFriendRequest(ctx context.Context, actor *domain.User, toUserID, note string) (*domain.FriendRequest, error) {
	if err := requireKeyInitialized(actor); err != nil {
		return nil, err
	}
	if err := s.d.allowRate("friend_req:user:"+actor.ID, 20, time.Hour); err != nil {
		return nil, err
	}

	toUserID = strings.TrimSpace(toUserID)
	if toUserID == "" {
		return nil, domain.ErrInvalidArgument("目标用户 ID 不能为空")
	}
	if toUserID == actor.ID {
		return nil, domain.ErrInvalidArgument("不能添加自己为好友")
	}
	note = strings.TrimSpace(note)
	if runeLen(note) > 200 {
		return nil, domain.ErrInvalidArgument("验证附言不能超过 200 个字符")
	}

	target, err := s.d.Repo.GetUserByID(ctx, toUserID)
	if err != nil {
		return nil, err
	}
	nowMs := s.d.Clock.NowMs()
	if target.Status == domain.UserStatusBanned {
		if target.BannedUntilMs != nil && *target.BannedUntilMs <= nowMs {
			if _, clearErr := s.d.Repo.ClearExpiredBan(ctx, target.ID, nowMs); clearErr != nil {
				return nil, clearErr
			}
			s.d.BannedUsers.Unban(target.ID)
			target.Status = domain.UserStatusActive
		} else {
			return nil, domain.NewAppError(http.StatusForbidden, domain.CodeUserBanned, "目标用户已被封禁，无法发送好友申请")
		}
	}

	areFriends, err := s.d.Repo.AreFriends(ctx, actor.ID, toUserID)
	if err != nil {
		return nil, err
	}
	if areFriends {
		return nil, domain.ErrConflict(domain.CodeAlreadyFriends, "你们已经是好友")
	}

	// If target already has a pending request to actor, merge and accept immediately.
	reverseReq, err := s.d.Repo.GetPendingFriendRequestBetween(ctx, toUserID, actor.ID)
	if err == nil && reverseReq != nil {
		accepted, convID, acceptErr := s.d.Repo.RespondFriendRequestAcceptTx(ctx, reverseReq.ID, actor.ID, nowMs)
		if acceptErr != nil {
			return nil, acceptErr
		}
		s.d.Hub.SendToUsers([]string{accepted.FromUserID, accepted.ToUserID}, domain.WSFrame{
			Type: "friend.accepted",
			Ts:   nowMs,
			Payload: map[string]any{
				"request":         accepted,
				"conversation_id": convID,
			},
		})
		return accepted, nil
	} else if err != nil {
		if appErr, ok := domain.AsAppError(err); !ok || appErr.Code != domain.CodeNotFound {
			return nil, err
		}
	}

	created, err := s.d.Repo.CreateFriendRequest(ctx, &domain.FriendRequest{
		FromUserID:  actor.ID,
		ToUserID:    toUserID,
		Note:        note,
		Status:      domain.FriendReqPending,
		CreatedAtMs: nowMs,
		UpdatedAtMs: nowMs,
	})
	if err != nil {
		return nil, err
	}

	s.d.Hub.SendToUser(toUserID, domain.WSFrame{
		Type: "friend.request",
		Ts:   nowMs,
		Payload: map[string]any{
			"request": created,
		},
	})

	return created, nil
}

// ListFriendRequests lists incoming and outgoing friend requests for actor.
func (s *FriendService) ListFriendRequests(ctx context.Context, actor *domain.User) (incoming []domain.FriendRequest, outgoing []domain.FriendRequest, err error) {
	if err := requireKeyInitialized(actor); err != nil {
		return nil, nil, err
	}
	return s.d.Repo.ListFriendRequestsForUser(ctx, actor.ID)
}

// RespondFriendRequest handles accepting, rejecting, or canceling a pending friend request.
func (s *FriendService) RespondFriendRequest(ctx context.Context, actor *domain.User, reqID, action string) (*domain.FriendRequest, string, error) {
	if err := requireKeyInitialized(actor); err != nil {
		return nil, "", err
	}
	reqID = strings.TrimSpace(reqID)
	if reqID == "" {
		return nil, "", domain.ErrInvalidArgument("好友申请 ID 不能为空")
	}
	action = strings.TrimSpace(action)

	req, err := s.d.Repo.GetFriendRequestByID(ctx, reqID)
	if err != nil {
		return nil, "", err
	}

	nowMs := s.d.Clock.NowMs()

	switch action {
	case "accept":
		if req.ToUserID != actor.ID {
			return nil, "", domain.ErrForbidden("无权同意该好友申请")
		}
		// Ensure applicant is not currently banned.
		sender, err := s.d.Repo.GetUserByID(ctx, req.FromUserID)
		if err != nil {
			return nil, "", err
		}
		if sender.Status == domain.UserStatusBanned {
			if sender.BannedUntilMs != nil && *sender.BannedUntilMs <= nowMs {
				_, _ = s.d.Repo.ClearExpiredBan(ctx, sender.ID, nowMs)
				s.d.BannedUsers.Unban(sender.ID)
			} else {
				return nil, "", domain.NewAppError(http.StatusForbidden, domain.CodeUserBanned, "对方账号已被封禁，无法同意好友申请")
			}
		}

		updated, convID, err := s.d.Repo.RespondFriendRequestAcceptTx(ctx, reqID, actor.ID, nowMs)
		if err != nil {
			return nil, "", err
		}
		s.d.Hub.SendToUsers([]string{updated.FromUserID, updated.ToUserID}, domain.WSFrame{
			Type: "friend.accepted",
			Ts:   nowMs,
			Payload: map[string]any{
				"request":         updated,
				"conversation_id": convID,
			},
		})
		return updated, convID, nil

	case "reject":
		if req.ToUserID != actor.ID {
			return nil, "", domain.ErrForbidden("无权拒绝该好友申请")
		}
		updated, err := s.d.Repo.UpdateFriendRequestStatus(ctx, reqID, domain.FriendReqRejected, nowMs)
		if err != nil {
			return nil, "", err
		}
		return updated, "", nil

	case "cancel":
		if req.FromUserID != actor.ID {
			return nil, "", domain.ErrForbidden("无权取消该好友申请")
		}
		updated, err := s.d.Repo.UpdateFriendRequestStatus(ctx, reqID, domain.FriendReqCanceled, nowMs)
		if err != nil {
			return nil, "", err
		}
		return updated, "", nil

	default:
		return nil, "", domain.ErrInvalidArgument("action 必须为 accept、reject 或 cancel")
	}
}

// ListFriends returns the actor's active friends and their direct conversation IDs.
func (s *FriendService) ListFriends(ctx context.Context, actor *domain.User) ([]domain.FriendDTO, error) {
	if err := requireKeyInitialized(actor); err != nil {
		return nil, err
	}
	return s.d.Repo.ListFriends(ctx, actor.ID)
}

// RemoveFriend removes the friendship between actor and friendID and notifies both parties.
func (s *FriendService) RemoveFriend(ctx context.Context, actor *domain.User, friendID string) error {
	if err := requireKeyInitialized(actor); err != nil {
		return err
	}
	friendID = strings.TrimSpace(friendID)
	if friendID == "" || friendID == actor.ID {
		return domain.ErrInvalidArgument("无效的好友 ID")
	}

	convID, err := s.d.Repo.DeleteFriendship(ctx, actor.ID, friendID)
	if err != nil {
		return err
	}

	nowMs := s.d.Clock.NowMs()
	s.d.Hub.SendToUser(friendID, domain.WSFrame{
		Type: "friend.removed",
		Ts:   nowMs,
		Payload: map[string]any{
			"friend_id":       actor.ID,
			"conversation_id": convID,
		},
	})
	s.d.Hub.SendToUser(actor.ID, domain.WSFrame{
		Type: "friend.removed",
		Ts:   nowMs,
		Payload: map[string]any{
			"friend_id":       friendID,
			"conversation_id": convID,
		},
	})
	return nil
}

// SetFriendRemark sets or clears actor's private remark for a friend.
func (s *FriendService) SetFriendRemark(ctx context.Context, actor *domain.User, friendID, remark string) (string, error) {
	if err := requireKeyInitialized(actor); err != nil {
		return "", err
	}
	friendID = strings.TrimSpace(friendID)
	if friendID == "" || friendID == actor.ID {
		return "", domain.ErrInvalidArgument("无效的好友 ID")
	}
	remark = strings.TrimSpace(remark)
	if utf8.RuneCountInString(remark) > 40 {
		return "", domain.ErrInvalidArgument("好友备注长度不能超过 40 个字符")
	}
	if err := s.d.Repo.SetFriendRemark(ctx, actor.ID, friendID, remark, s.d.Clock.NowMs()); err != nil {
		return "", err
	}
	return remark, nil
}
