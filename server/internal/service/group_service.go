package service

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"chat-server/internal/domain"
)

const (
	maxGroupMembersLimit  = 500
	maxGroupEnvelopeBytes = 4096
)

// GroupService manages group lifecycles, membership permissions, join approvals,
// and epoch-based E2EE group key rotations.
type GroupService struct {
	d    *Deps
	auth *AuthService
}

// GroupEnvelopeInput represents one member's sealed group key envelope in API requests.
type GroupEnvelopeInput struct {
	RecipientUserID      string `json:"recipient_user_id"`
	RecipientKeyVersion  int    `json:"recipient_key_version"`
	EphemeralPubB64      string `json:"ephemeral_pub_b64"`
	EncryptedGroupKeyB64 string `json:"encrypted_group_key_b64"`
	NonceB64             string `json:"nonce_b64"`
	SignatureB64         string `json:"signature_b64"`
}

// CreateGroupInput is the payload for POST /api/v1/groups.
type CreateGroupInput struct {
	GroupID          string               `json:"group_id"`
	Name             string               `json:"name"`
	Description      string               `json:"description"`
	JoinPolicy       string               `json:"join_policy"`
	MemberIDs        []string             `json:"member_ids"`
	InitialEnvelopes []GroupEnvelopeInput `json:"initial_envelopes"`
}

// UpdateGroupInput is the payload for PATCH /api/v1/groups/:id.
type UpdateGroupInput struct {
	Name        *string `json:"name"`
	Description *string `json:"description"`
	JoinPolicy  *string `json:"join_policy"`
}

// JoinGroupResult is returned by POST /api/v1/groups/:id/join.
type JoinGroupResult struct {
	Joined  bool                     `json:"joined"`
	Request *domain.GroupJoinRequest `json:"request,omitempty"`
}

// RotateGroupKeysResult is returned by POST /api/v1/groups/:id/keys/rotate.
type RotateGroupKeysResult struct {
	KeyEpoch         int  `json:"key_epoch"`
	NeedsKeyRotation bool `json:"needs_key_rotation"`
}

// CreateGroup creates a new E2EE group conversation with owner + optional initial members.
// Supports both the recommended 2-step flow (current_key_epoch=0, needs_key_rotation=true)
// and optional 1-step initial_envelopes submission.
func (s *GroupService) CreateGroup(ctx context.Context, owner *domain.User, in CreateGroupInput) (*domain.GroupDetailDTO, error) {
	if err := requireKeyInitialized(owner); err != nil {
		return nil, err
	}
	if err := s.d.allowRate("create_group:user:"+owner.ID, 10, time.Hour); err != nil {
		return nil, err
	}

	name := strings.TrimSpace(in.Name)
	if n := runeLen(name); n < 2 || n > 40 {
		return nil, domain.ErrInvalidArgument("群名称长度须为 2~40 个字符")
	}
	desc := strings.TrimSpace(in.Description)
	if runeLen(desc) > 200 {
		return nil, domain.ErrInvalidArgument("群简介不能超过 200 个字符")
	}
	policy := strings.TrimSpace(in.JoinPolicy)
	if policy == "" {
		policy = domain.GroupPolicyApproval
	}
	if !isValidJoinPolicy(policy) {
		return nil, domain.ErrInvalidArgument("join_policy 必须为 open、approval 或 invite_only")
	}

	groupID := strings.TrimSpace(in.GroupID)
	if groupID != "" {
		if _, err := uuid.Parse(groupID); err != nil {
			return nil, domain.ErrInvalidArgument("group_id 必须为合法 UUID")
		}
	}

	// Validate all optional initial members are active and have initialized E2EE keys.
	validMembers := make([]string, 0, len(in.MemberIDs))
	seen := map[string]struct{}{owner.ID: {}}
	for _, rawUID := range in.MemberIDs {
		uid := strings.TrimSpace(rawUID)
		if uid == "" {
			continue
		}
		if _, dup := seen[uid]; dup {
			continue
		}
		seen[uid] = struct{}{}
		if err := s.validateEligibleGroupMember(ctx, uid); err != nil {
			return nil, err
		}
		validMembers = append(validMembers, uid)
	}

	nowMs := s.d.Clock.NowMs()
	conv := &domain.Conversation{
		ID:          groupID,
		Type:        domain.ConversationTypeGroup,
		CreatedAtMs: nowMs,
		UpdatedAtMs: nowMs,
	}
	grp := &domain.Group{
		ConversationID:   groupID,
		Name:             name,
		Description:      desc,
		OwnerID:          owner.ID,
		JoinPolicy:       policy,
		MaxMembers:       200,
		CurrentKeyEpoch:  0,
		NeedsKeyRotation: true,
		Status:           domain.GroupStatusActive,
		CreatedAtMs:      nowMs,
		UpdatedAtMs:      nowMs,
	}

	eventID, err := s.d.Repo.CreateGroupTx(ctx, conv, grp, validMembers)
	if err != nil {
		return nil, err
	}

	// Support optional one-step initial epoch=1 envelopes if caller supplied them.
	if len(in.InitialEnvelopes) > 0 {
		if _, rotErr := s.RotateGroupKeys(ctx, grp.ConversationID, owner, 0, in.InitialEnvelopes); rotErr != nil {
			return nil, rotErr
		}
	}

	detail, err := s.d.Repo.GetGroupDetail(ctx, grp.ConversationID)
	if err != nil {
		return nil, err
	}

	allMemberIDs := make([]string, 0, len(detail.Members))
	for _, m := range detail.Members {
		allMemberIDs = append(allMemberIDs, m.UserID)
	}
	s.d.Hub.SendToUsers(allMemberIDs, domain.WSFrame{
		Type: "group.updated",
		Ts:   nowMs,
		Payload: map[string]any{
			"event_id": eventID,
			"group_id": detail.ID,
		},
	})

	return detail, nil
}

// GetGroupDetail returns full group metadata and members for a group member or super_admin.
func (s *GroupService) GetGroupDetail(ctx context.Context, groupID string, actor *domain.User) (*domain.GroupDetailDTO, error) {
	detail, err := s.d.Repo.GetGroupDetail(ctx, groupID)
	if err != nil {
		return nil, err
	}
	if actor.SystemRole == domain.RoleSuperAdmin {
		return detail, nil
	}
	isMember, err := s.d.Repo.IsConversationMember(ctx, groupID, actor.ID)
	if err != nil {
		return nil, err
	}
	if !isMember {
		return nil, domain.ErrForbidden("非群成员无权查看群组详情")
	}
	return detail, nil
}

// UpdateGroup allows group owners and admins to update name, description, or join policy.
func (s *GroupService) UpdateGroup(ctx context.Context, groupID string, actor *domain.User, in UpdateGroupInput) (*domain.GroupDetailDTO, error) {
	g, err := s.getActiveGroup(ctx, groupID)
	if err != nil {
		return nil, err
	}

	member, err := s.requireGroupMember(ctx, groupID, actor.ID)
	if err != nil {
		return nil, err
	}
	if member.Role != domain.MemberRoleOwner && member.Role != domain.MemberRoleAdmin {
		return nil, domain.ErrForbidden("仅群主或管理员可修改群资料")
	}

	name := g.Name
	if in.Name != nil {
		name = strings.TrimSpace(*in.Name)
		if n := runeLen(name); n < 2 || n > 40 {
			return nil, domain.ErrInvalidArgument("群名称长度须为 2~40 个字符")
		}
	}
	desc := g.Description
	if in.Description != nil {
		desc = strings.TrimSpace(*in.Description)
		if runeLen(desc) > 200 {
			return nil, domain.ErrInvalidArgument("群简介不能超过 200 个字符")
		}
	}
	policy := g.JoinPolicy
	if in.JoinPolicy != nil {
		policy = strings.TrimSpace(*in.JoinPolicy)
		if !isValidJoinPolicy(policy) {
			return nil, domain.ErrInvalidArgument("join_policy 必须为 open、approval 或 invite_only")
		}
	}

	nowMs := s.d.Clock.NowMs()
	eventID, err := s.d.Repo.UpdateGroupInfo(ctx, groupID, name, desc, policy, nowMs)
	if err != nil {
		return nil, err
	}

	detail, err := s.d.Repo.GetGroupDetail(ctx, groupID)
	if err != nil {
		return nil, err
	}

	memberIDs := make([]string, 0, len(detail.Members))
	for _, m := range detail.Members {
		memberIDs = append(memberIDs, m.UserID)
	}
	s.d.Hub.SendToUsers(memberIDs, domain.WSFrame{
		Type: "group.updated",
		Ts:   nowMs,
		Payload: map[string]any{
			"event_id": eventID,
			"group_id": groupID,
		},
	})

	return detail, nil
}

// JoinGroup joins an open group immediately or submits a join request for an approval group.
func (s *GroupService) JoinGroup(ctx context.Context, groupID string, actor *domain.User, note string) (*JoinGroupResult, error) {
	if err := requireKeyInitialized(actor); err != nil {
		return nil, err
	}
	g, err := s.getActiveGroup(ctx, groupID)
	if err != nil {
		return nil, err
	}

	already, err := s.d.Repo.IsConversationMember(ctx, groupID, actor.ID)
	if err != nil {
		return nil, err
	}
	if already {
		return nil, domain.ErrConflict(domain.CodeAlreadyMember, "您已经是该群成员")
	}

	nowMs := s.d.Clock.NowMs()

	switch g.JoinPolicy {
	case domain.GroupPolicyInviteOnly:
		return nil, domain.ErrForbidden("该群仅允许通过邀请加入")

	case domain.GroupPolicyOpen:
		added, eventID, err := s.d.Repo.AddGroupMembersTx(ctx, groupID, []string{actor.ID}, nowMs)
		if err != nil {
			return nil, err
		}
		if len(added) > 0 {
			s.broadcastMemberChangedAndRotation(ctx, groupID, eventID, "joined", actor.ID, g.CurrentKeyEpoch, nil, nowMs)
		}
		return &JoinGroupResult{Joined: true}, nil

	case domain.GroupPolicyApproval:
		note = strings.TrimSpace(note)
		if runeLen(note) > 200 {
			return nil, domain.ErrInvalidArgument("入群申请说明不能超过 200 个字符")
		}
		req, err := s.d.Repo.CreateGroupJoinRequest(ctx, &domain.GroupJoinRequest{
			GroupID:     groupID,
			UserID:      actor.ID,
			Note:        note,
			Status:      domain.GroupReqPending,
			CreatedAtMs: nowMs,
			UpdatedAtMs: nowMs,
		})
		if err != nil {
			return nil, err
		}
		return &JoinGroupResult{Joined: false, Request: req}, nil

	default:
		return nil, domain.ErrInternal(nil)
	}
}

// ListJoinRequests lists pending join requests for owners and admins.
func (s *GroupService) ListJoinRequests(ctx context.Context, groupID string, actor *domain.User) ([]domain.GroupJoinRequest, error) {
	if _, err := s.d.Repo.GetGroupByID(ctx, groupID); err != nil {
		return nil, err
	}
	member, err := s.requireGroupMember(ctx, groupID, actor.ID)
	if err != nil {
		return nil, err
	}
	if member.Role != domain.MemberRoleOwner && member.Role != domain.MemberRoleAdmin {
		return nil, domain.ErrForbidden("仅群主或管理员可查看入群申请")
	}
	return s.d.Repo.ListPendingGroupJoinRequests(ctx, groupID)
}

// ReviewJoinRequest approves or rejects a pending join request.
func (s *GroupService) ReviewJoinRequest(ctx context.Context, groupID, reqID string, actor *domain.User, action string) (*domain.GroupJoinRequest, error) {
	g, err := s.getActiveGroup(ctx, groupID)
	if err != nil {
		return nil, err
	}
	member, err := s.requireGroupMember(ctx, groupID, actor.ID)
	if err != nil {
		return nil, err
	}
	if member.Role != domain.MemberRoleOwner && member.Role != domain.MemberRoleAdmin {
		return nil, domain.ErrForbidden("仅群主或管理员可审批入群申请")
	}

	action = strings.TrimSpace(action)
	if action != "accept" && action != "reject" {
		return nil, domain.ErrInvalidArgument("action 必须为 accept 或 reject")
	}

	if action == "accept" {
		existingReq, err := s.d.Repo.GetGroupJoinRequestByID(ctx, reqID)
		if err != nil {
			return nil, err
		}
		if existingReq.GroupID != groupID {
			return nil, domain.ErrNotFound("入群申请不存在")
		}
		if err := s.validateEligibleGroupMember(ctx, existingReq.UserID); err != nil {
			return nil, err
		}
	}

	nowMs := s.d.Clock.NowMs()
	updated, eventID, err := s.d.Repo.ReviewGroupJoinRequestTx(ctx, reqID, groupID, actor.ID, action, nowMs)
	if err != nil {
		return nil, err
	}

	if action == "accept" && eventID > 0 {
		s.broadcastMemberChangedAndRotation(ctx, groupID, eventID, "joined", updated.UserID, g.CurrentKeyEpoch, nil, nowMs)
	}
	return updated, nil
}

// InviteMembers adds eligible users to the group and triggers group key rotation.
func (s *GroupService) InviteMembers(ctx context.Context, groupID string, actor *domain.User, userIDs []string) ([]string, error) {
	if err := requireKeyInitialized(actor); err != nil {
		return nil, err
	}
	g, err := s.getActiveGroup(ctx, groupID)
	if err != nil {
		return nil, err
	}
	member, err := s.requireGroupMember(ctx, groupID, actor.ID)
	if err != nil {
		return nil, err
	}
	if member.Role == domain.MemberRoleMember && g.JoinPolicy != domain.GroupPolicyOpen {
		return nil, domain.ErrForbidden("当前群策略仅允许群主或管理员邀请成员")
	}

	if len(userIDs) == 0 || len(userIDs) > 100 {
		return nil, domain.ErrInvalidArgument("邀请用户列表不能为空且单次不超过 100 人")
	}

	cleanIDs := make([]string, 0, len(userIDs))
	seen := make(map[string]struct{}, len(userIDs))
	for _, raw := range userIDs {
		uid := strings.TrimSpace(raw)
		if uid == "" {
			continue
		}
		if _, dup := seen[uid]; dup {
			continue
		}
		seen[uid] = struct{}{}
		if err := s.validateEligibleGroupMember(ctx, uid); err != nil {
			return nil, err
		}
		cleanIDs = append(cleanIDs, uid)
	}
	if len(cleanIDs) == 0 {
		return nil, domain.ErrInvalidArgument("邀请用户列表不能为空")
	}

	nowMs := s.d.Clock.NowMs()
	added, eventID, err := s.d.Repo.AddGroupMembersTx(ctx, groupID, cleanIDs, nowMs)
	if err != nil {
		return nil, err
	}

	if len(added) > 0 {
		memberIDs, _ := s.d.Repo.ListMemberIDs(ctx, groupID)
		for _, uid := range added {
			s.d.Hub.SendToUsers(memberIDs, domain.WSFrame{
				Type: "group.member_changed",
				Ts:   nowMs,
				Payload: map[string]any{
					"event_id":           eventID,
					"group_id":           groupID,
					"action":             "joined",
					"user_id":            uid,
					"needs_key_rotation": true,
				},
			})
		}
		s.d.Hub.SendToUsers(memberIDs, domain.WSFrame{
			Type: "group.key_rotation_required",
			Ts:   nowMs,
			Payload: map[string]any{
				"group_id":          groupID,
				"current_key_epoch": g.CurrentKeyEpoch,
			},
		})
	}

	return added, nil
}

// UpdateMemberRole allows only the group owner to promote/demote a member between admin and member.
func (s *GroupService) UpdateMemberRole(ctx context.Context, groupID string, actor *domain.User, targetID, role string) error {
	g, err := s.getActiveGroup(ctx, groupID)
	if err != nil {
		return err
	}
	if g.OwnerID != actor.ID {
		return domain.ErrForbidden("仅群主可设置管理员")
	}
	targetID = strings.TrimSpace(targetID)
	if targetID == "" || targetID == actor.ID {
		return domain.ErrInvalidArgument("不能修改群主自身角色")
	}
	role = strings.TrimSpace(role)
	if role != domain.MemberRoleAdmin && role != domain.MemberRoleMember {
		return domain.ErrInvalidArgument("role 必须为 admin 或 member")
	}

	nowMs := s.d.Clock.NowMs()
	eventID, err := s.d.Repo.UpdateMemberRole(ctx, groupID, targetID, role, nowMs)
	if err != nil {
		return err
	}

	memberIDs, _ := s.d.Repo.ListMemberIDs(ctx, groupID)
	s.d.Hub.SendToUsers(memberIDs, domain.WSFrame{
		Type: "group.updated",
		Ts:   nowMs,
		Payload: map[string]any{
			"event_id": eventID,
			"group_id": groupID,
		},
	})
	return nil
}

// RemoveOrLeaveMember handles both voluntary self-leave (allowed even in banned groups for non-owners)
// and kicking another member (owner kicks admin/member, admin kicks member, forbidden when banned).
func (s *GroupService) RemoveOrLeaveMember(ctx context.Context, groupID string, actor *domain.User, targetID string) error {
	g, err := s.d.Repo.GetGroupByID(ctx, groupID)
	if err != nil {
		return err
	}
	if g.Status == domain.GroupStatusDisbanded {
		return domain.ErrForbidden("群组已解散")
	}

	actorMember, err := s.requireGroupMember(ctx, groupID, actor.ID)
	if err != nil {
		return err
	}

	targetID = strings.TrimSpace(targetID)
	if targetID == "" {
		return domain.ErrInvalidArgument("目标成员 ID 不能为空")
	}

	isSelf := targetID == actor.ID
	action := "kicked"

	if isSelf {
		action = "left"
		// Group owner cannot leave directly; must transfer ownership or disband first.
		if actorMember.Role == domain.MemberRoleOwner || g.OwnerID == actor.ID {
			return domain.ErrConflict(domain.CodeConflict, "群主不可直接退群，请先转让群主或解散群组")
		}
		// Note: voluntary self-leave is explicitly permitted even when g.Status == 'banned'.
	} else {
		// Kicking others is blocked if the group is banned.
		if banned, reason := s.d.BannedGroups.IsBanned(groupID); banned {
			return errGroupBanned(reason)
		}
		if g.Status == domain.GroupStatusBanned {
			reason := derefString(g.BanReason)
			s.d.BannedGroups.SetBanned(groupID, reason)
			return errGroupBanned(reason)
		}

		targetMember, err := s.d.Repo.GetMember(ctx, groupID, targetID)
		if err != nil {
			if appErr, ok := domain.AsAppError(err); ok && appErr.Code == domain.CodeNotFound {
				return domain.ErrNotFound("目标成员不在该群中")
			}
			return err
		}

		switch actorMember.Role {
		case domain.MemberRoleOwner:
			if targetMember.Role == domain.MemberRoleOwner {
				return domain.ErrForbidden("不能踢出群主")
			}
		case domain.MemberRoleAdmin:
			if targetMember.Role != domain.MemberRoleMember {
				return domain.ErrForbidden("管理员只能踢出普通成员")
			}
		default:
			return domain.ErrForbidden("普通成员无权踢人")
		}
	}

	// Capture member list BEFORE removal so the removed user also receives group.member_changed.
	prevMembers, _ := s.d.Repo.ListMemberIDs(ctx, groupID)

	nowMs := s.d.Clock.NowMs()
	eventID, err := s.d.Repo.RemoveGroupMemberTx(ctx, groupID, targetID, action, nowMs)
	if err != nil {
		return err
	}

	// Broadcast member_changed to everyone including the departing/kicked member.
	s.d.Hub.SendToUsers(prevMembers, domain.WSFrame{
		Type: "group.member_changed",
		Ts:   nowMs,
		Payload: map[string]any{
			"event_id":           eventID,
			"group_id":           groupID,
			"action":             action,
			"user_id":            targetID,
			"needs_key_rotation": true,
		},
	})

	// Notify remaining members that key rotation is required (if group is still active).
	if g.Status == domain.GroupStatusActive {
		remaining := make([]string, 0, len(prevMembers))
		for _, uid := range prevMembers {
			if uid != targetID {
				remaining = append(remaining, uid)
			}
		}
		s.d.Hub.SendToUsers(remaining, domain.WSFrame{
			Type: "group.key_rotation_required",
			Ts:   nowMs,
			Payload: map[string]any{
				"group_id":          groupID,
				"current_key_epoch": g.CurrentKeyEpoch,
			},
		})
	}
	return nil
}

// TransferOwner transfers group ownership from the current owner to another active group member.
func (s *GroupService) TransferOwner(ctx context.Context, groupID string, actor *domain.User, newOwnerID string) error {
	g, err := s.getActiveGroup(ctx, groupID)
	if err != nil {
		return err
	}
	if g.OwnerID != actor.ID {
		return domain.ErrForbidden("仅群主可转让群组")
	}
	newOwnerID = strings.TrimSpace(newOwnerID)
	if newOwnerID == "" || newOwnerID == actor.ID {
		return domain.ErrInvalidArgument("无效的新群主用户 ID")
	}

	nowMs := s.d.Clock.NowMs()
	eventID, err := s.d.Repo.TransferGroupOwnerTx(ctx, groupID, actor.ID, newOwnerID, nowMs)
	if err != nil {
		return err
	}

	memberIDs, _ := s.d.Repo.ListMemberIDs(ctx, groupID)
	s.d.Hub.SendToUsers(memberIDs, domain.WSFrame{
		Type: "group.updated",
		Ts:   nowMs,
		Payload: map[string]any{
			"event_id": eventID,
			"group_id": groupID,
		},
	})
	return nil
}

// DisbandGroup allows only the group owner to permanently disband the group.
func (s *GroupService) DisbandGroup(ctx context.Context, groupID string, actor *domain.User) error {
	g, err := s.getActiveGroup(ctx, groupID)
	if err != nil {
		return err
	}
	if g.OwnerID != actor.ID {
		return domain.ErrForbidden("仅群主可解散群组")
	}

	nowMs := s.d.Clock.NowMs()
	eventID, memberIDs, err := s.d.Repo.DisbandGroupTx(ctx, groupID, nowMs)
	if err != nil {
		return err
	}

	s.d.Hub.SendToUsers(memberIDs, domain.WSFrame{
		Type: "group.updated",
		Ts:   nowMs,
		Payload: map[string]any{
			"event_id": eventID,
			"group_id": groupID,
		},
	})
	return nil
}

// RotateGroupKeys validates sealed envelopes and atomically advances the group's E2EE key epoch.
func (s *GroupService) RotateGroupKeys(ctx context.Context, groupID string, actor *domain.User, expectedEpoch int, envelopes []GroupEnvelopeInput) (*RotateGroupKeysResult, error) {
	if err := requireKeyInitialized(actor); err != nil {
		return nil, err
	}
	if _, err := s.getActiveGroup(ctx, groupID); err != nil {
		return nil, err
	}
	if _, err := s.requireGroupMember(ctx, groupID, actor.ID); err != nil {
		return nil, err
	}
	if expectedEpoch < 0 {
		return nil, domain.ErrInvalidArgument("expected_epoch 不能为负数")
	}
	if len(envelopes) == 0 || len(envelopes) > maxGroupMembersLimit {
		return nil, domain.ErrInvalidArgument("群密钥信封列表不能为空或超过成员上限")
	}

	domainEnvs := make([]domain.GroupKeyEnvelope, 0, len(envelopes))
	for _, item := range envelopes {
		recipientID := strings.TrimSpace(item.RecipientUserID)
		if recipientID == "" {
			return nil, domain.ErrInvalidArgument("信封缺少 recipient_user_id")
		}
		ephPub, err := decodeBase64Strict(item.EphemeralPubB64)
		if err != nil || len(ephPub) != x25519PubBytes {
			return nil, domain.ErrInvalidArgument("信封 ephemeral_pub_b64 必须为 32 字节 Base64")
		}
		nonce, err := decodeBase64Strict(item.NonceB64)
		if err != nil || len(nonce) != gcmNonceBytes {
			return nil, domain.ErrInvalidArgument("信封 nonce_b64 必须为 12 字节 Base64")
		}
		sig, err := decodeBase64Strict(item.SignatureB64)
		if err != nil || len(sig) != ed25519SigBytes {
			return nil, domain.ErrInvalidArgument("信封 signature_b64 必须为 64 字节 Base64")
		}
		encGK, err := decodeBase64Strict(item.EncryptedGroupKeyB64)
		if err != nil || len(encGK) == 0 || len(encGK) > maxGroupEnvelopeBytes {
			return nil, domain.ErrInvalidArgument("信封 encrypted_group_key_b64 不能为空")
		}
		keyVer := item.RecipientKeyVersion
		if keyVer <= 0 {
			keyVer = 1
		}
		domainEnvs = append(domainEnvs, domain.GroupKeyEnvelope{
			GroupID:             groupID,
			RecipientUserID:     recipientID,
			RecipientKeyVersion: keyVer,
			SenderUserID:        actor.ID,
			EphemeralPub:        ephPub,
			EncryptedGroupKey:   encGK,
			Nonce:               nonce,
			Signature:           sig,
		})
	}

	nowMs := s.d.Clock.NowMs()
	newEpoch, eventID, err := s.d.Repo.RotateGroupKeysTx(ctx, groupID, expectedEpoch, actor.ID, domainEnvs, nowMs)
	if err != nil {
		return nil, err
	}

	memberIDs, _ := s.d.Repo.ListMemberIDs(ctx, groupID)
	s.d.Hub.SendToUsers(memberIDs, domain.WSFrame{
		Type: "group.key_rotated",
		Ts:   nowMs,
		Payload: map[string]any{
			"event_id":  eventID,
			"group_id":  groupID,
			"key_epoch": newEpoch,
		},
	})

	return &RotateGroupKeysResult{
		KeyEpoch:         newEpoch,
		NeedsKeyRotation: false,
	}, nil
}

// ListMyGroupKeyEnvelopes returns all sealed group key envelopes addressed to actor with key_epoch > afterEpoch.
func (s *GroupService) ListMyGroupKeyEnvelopes(ctx context.Context, groupID string, actor *domain.User, afterEpoch int) ([]domain.GroupKeyEnvelopeDTO, error) {
	if afterEpoch < 0 {
		return nil, domain.ErrInvalidArgument("after_epoch 不能为负数")
	}
	if _, err := s.d.Repo.GetGroupByID(ctx, groupID); err != nil {
		return nil, err
	}
	if _, err := s.requireGroupMember(ctx, groupID, actor.ID); err != nil {
		return nil, err
	}

	envs, err := s.d.Repo.ListGroupKeyEnvelopesForUser(ctx, groupID, actor.ID, afterEpoch)
	if err != nil {
		return nil, err
	}
	out := make([]domain.GroupKeyEnvelopeDTO, 0, len(envs))
	for i := range envs {
		out = append(out, envs[i].ToDTO())
	}
	return out, nil
}

func (s *GroupService) getActiveGroup(ctx context.Context, groupID string) (*domain.Group, error) {
	if banned, reason := s.d.BannedGroups.IsBanned(groupID); banned {
		return nil, errGroupBanned(reason)
	}
	g, err := s.d.Repo.GetGroupByID(ctx, groupID)
	if err != nil {
		return nil, err
	}
	if g.Status == domain.GroupStatusBanned {
		reason := derefString(g.BanReason)
		s.d.BannedGroups.SetBanned(groupID, reason)
		return nil, errGroupBanned(reason)
	}
	if g.Status == domain.GroupStatusDisbanded {
		return nil, domain.ErrForbidden("群组已解散")
	}
	return g, nil
}

func (s *GroupService) requireGroupMember(ctx context.Context, groupID, userID string) (*domain.ConversationMember, error) {
	m, err := s.d.Repo.GetMember(ctx, groupID, userID)
	if err != nil {
		if appErr, ok := domain.AsAppError(err); ok && appErr.Code == domain.CodeNotFound {
			return nil, domain.ErrForbidden("您不是该群成员")
		}
		return nil, err
	}
	return m, nil
}

func (s *GroupService) validateEligibleGroupMember(ctx context.Context, userID string) error {
	u, err := s.d.Repo.GetUserByID(ctx, userID)
	if err != nil {
		return err
	}
	nowMs := s.d.Clock.NowMs()
	if u.Status == domain.UserStatusBanned {
		if u.BannedUntilMs != nil && *u.BannedUntilMs <= nowMs {
			_, _ = s.d.Repo.ClearExpiredBan(ctx, u.ID, nowMs)
			s.d.BannedUsers.Unban(u.ID)
		} else {
			return domain.NewAppError(http.StatusForbidden, domain.CodeUserBanned, "存在已封禁用户，无法加入群组")
		}
	}
	if !u.KeyInitialized {
		return domain.NewAppError(http.StatusForbidden, domain.CodeKeyNotInitialized, "目标用户尚未完成加密密钥初始化，暂无法加入群组")
	}
	return nil
}

func (s *GroupService) broadcastMemberChangedAndRotation(ctx context.Context, groupID string, eventID int64, action, changedUserID string, currentEpoch int, extraNotify []string, nowMs int64) {
	memberIDs, _ := s.d.Repo.ListMemberIDs(ctx, groupID)
	notifyChanged := append(append([]string(nil), memberIDs...), extraNotify...)
	s.d.Hub.SendToUsers(notifyChanged, domain.WSFrame{
		Type: "group.member_changed",
		Ts:   nowMs,
		Payload: map[string]any{
			"event_id":           eventID,
			"group_id":           groupID,
			"action":             action,
			"user_id":            changedUserID,
			"needs_key_rotation": true,
		},
	})
	s.d.Hub.SendToUsers(memberIDs, domain.WSFrame{
		Type: "group.key_rotation_required",
		Ts:   nowMs,
		Payload: map[string]any{
			"group_id":          groupID,
			"current_key_epoch": currentEpoch,
		},
	})
}

func isValidJoinPolicy(p string) bool {
	return p == domain.GroupPolicyOpen || p == domain.GroupPolicyApproval || p == domain.GroupPolicyInviteOnly
}
