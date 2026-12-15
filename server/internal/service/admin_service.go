package service

import (
	"context"
	"strings"
	"time"

	"chat-server/internal/domain"
)

// AdminService implements super_admin governance over users, groups, and audit logs.
type AdminService struct {
	d *Deps
}

// ListUsersResult is returned by GET /api/v1/admin/users.
type ListUsersResult struct {
	Users []domain.UserDTO `json:"users"`
	Total int              `json:"total"`
}

// ListGroupsResult is returned by GET /api/v1/admin/groups.
type ListGroupsResult struct {
	Groups []domain.AdminGroupDTO `json:"groups"`
	Total  int                    `json:"total"`
}

// ListAuditLogsResult is returned by GET /api/v1/admin/audit-logs.
type ListAuditLogsResult struct {
	Logs  []domain.AuditLogDTO `json:"logs"`
	Total int                  `json:"total"`
}

func requireSuperAdmin(actor *domain.User) error {
	if actor == nil || actor.SystemRole != domain.RoleSuperAdmin {
		return domain.ErrForbidden("需要超级管理员权限")
	}
	return nil
}

// ListUsers returns paginated users for the super admin console.
func (s *AdminService) ListUsers(ctx context.Context, admin *domain.User, query, status string, page, pageSize int) (*ListUsersResult, error) {
	if err := requireSuperAdmin(admin); err != nil {
		return nil, err
	}
	status = strings.TrimSpace(status)
	if status != "" && status != domain.UserStatusActive && status != domain.UserStatusBanned {
		return nil, domain.ErrInvalidArgument("status 仅支持 active 或 banned")
	}
	limit, offset := normalizePagination(page, pageSize, 20)

	users, total, err := s.d.Repo.ListUsers(ctx, query, status, limit, offset)
	if err != nil {
		return nil, err
	}
	dtos := make([]domain.UserDTO, 0, len(users))
	for _, u := range users {
		dtos = append(dtos, u.ToDTO())
	}
	return &ListUsersResult{
		Users: dtos,
		Total: total,
	}, nil
}

// BanUser atomically bans targetID, revokes all sessions, writes an audit log,
// updates in-memory caches, and immediately force-disconnects all active WebSocket connections.
func (s *AdminService) BanUser(ctx context.Context, admin *domain.User, targetID, reason string, durationMinutes int) (*domain.UserDTO, error) {
	if err := requireSuperAdmin(admin); err != nil {
		return nil, err
	}
	targetID = strings.TrimSpace(targetID)
	if targetID == "" {
		return nil, domain.ErrInvalidArgument("目标用户 ID 不能为空")
	}
	if targetID == admin.ID {
		return nil, domain.ErrForbidden("不能封禁自己的账号")
	}
	reason = strings.TrimSpace(reason)
	if reason == "" || runeLen(reason) > 500 {
		return nil, domain.ErrInvalidArgument("封禁原因不能为空且不超过 500 个字符")
	}
	if durationMinutes < 0 {
		return nil, domain.ErrInvalidArgument("封禁时长不能为负数")
	}

	target, err := s.d.Repo.GetUserByID(ctx, targetID)
	if err != nil {
		return nil, err
	}
	if target.SystemRole == domain.RoleSuperAdmin && target.Status == domain.UserStatusActive {
		activeAdmins, err := s.d.Repo.CountActiveSuperAdmins(ctx)
		if err != nil {
			return nil, err
		}
		if activeAdmins <= 1 {
			return nil, domain.ErrConflict(domain.CodeConflict, "系统必须保留至少一名活跃的超级管理员")
		}
	}

	nowMs := s.d.Clock.NowMs()
	var untilMs *int64
	if durationMinutes > 0 {
		v := nowMs + int64(durationMinutes)*int64(time.Minute/time.Millisecond)
		untilMs = &v
	}

	updated, err := s.d.Repo.BanUserWithAuditTx(ctx, targetID, admin.ID, reason, untilMs, nowMs)
	if err != nil {
		return nil, err
	}

	// Immediately synchronize in-memory ban cache, evict sessions, and force-disconnect WS.
	s.d.BannedUsers.SetBanned(targetID, reason, untilMs)
	s.d.Sessions.DeleteByUserID(targetID)
	s.d.Hub.DisconnectUser(targetID, "user_banned", reason)

	dto := updated.ToDTO()
	return &dto, nil
}

// UnbanUser lifts a user's ban, logs an audit entry, and removes the user from BannedUserCache.
func (s *AdminService) UnbanUser(ctx context.Context, admin *domain.User, targetID, reason string) (*domain.UserDTO, error) {
	if err := requireSuperAdmin(admin); err != nil {
		return nil, err
	}
	targetID = strings.TrimSpace(targetID)
	if targetID == "" {
		return nil, domain.ErrInvalidArgument("目标用户 ID 不能为空")
	}
	reason = strings.TrimSpace(reason)
	if runeLen(reason) > 500 {
		return nil, domain.ErrInvalidArgument("解封说明不能超过 500 个字符")
	}

	nowMs := s.d.Clock.NowMs()
	updated, err := s.d.Repo.UnbanUserWithAuditTx(ctx, targetID, admin.ID, reason, nowMs)
	if err != nil {
		return nil, err
	}
	s.d.BannedUsers.Unban(targetID)

	dto := updated.ToDTO()
	return &dto, nil
}

// ListGroups returns paginated groups for the super admin console.
func (s *AdminService) ListGroups(ctx context.Context, admin *domain.User, query, status string, page, pageSize int) (*ListGroupsResult, error) {
	if err := requireSuperAdmin(admin); err != nil {
		return nil, err
	}
	status = strings.TrimSpace(status)
	if status != "" && status != domain.GroupStatusActive && status != domain.GroupStatusBanned && status != domain.GroupStatusDisbanded {
		return nil, domain.ErrInvalidArgument("status 仅支持 active、banned 或 disbanded")
	}
	limit, offset := normalizePagination(page, pageSize, 20)

	groups, total, err := s.d.Repo.ListAdminGroups(ctx, query, status, limit, offset)
	if err != nil {
		return nil, err
	}
	return &ListGroupsResult{
		Groups: groups,
		Total:  total,
	}, nil
}

// BanGroup bans a group, logs an audit entry, updates BannedGroupCache, and broadcasts group.banned.
func (s *AdminService) BanGroup(ctx context.Context, admin *domain.User, groupID, reason string) (*domain.AdminGroupDTO, error) {
	if err := requireSuperAdmin(admin); err != nil {
		return nil, err
	}
	groupID = strings.TrimSpace(groupID)
	if groupID == "" {
		return nil, domain.ErrInvalidArgument("群组 ID 不能为空")
	}
	reason = strings.TrimSpace(reason)
	if reason == "" || runeLen(reason) > 500 {
		return nil, domain.ErrInvalidArgument("封禁原因不能为空且不超过 500 个字符")
	}

	nowMs := s.d.Clock.NowMs()
	dto, eventID, memberIDs, err := s.d.Repo.BanGroupWithAuditTx(ctx, groupID, admin.ID, reason, nowMs)
	if err != nil {
		return nil, err
	}

	s.d.BannedGroups.SetBanned(groupID, reason)
	s.d.Hub.SendToUsers(memberIDs, domain.WSFrame{
		Type: "group.banned",
		Ts:   nowMs,
		Payload: map[string]any{
			"event_id": eventID,
			"group_id": groupID,
			"reason":   reason,
		},
	})
	return dto, nil
}

// UnbanGroup lifts a group ban, logs an audit entry, clears BannedGroupCache, and broadcasts group.unbanned.
func (s *AdminService) UnbanGroup(ctx context.Context, admin *domain.User, groupID, reason string) (*domain.AdminGroupDTO, error) {
	if err := requireSuperAdmin(admin); err != nil {
		return nil, err
	}
	groupID = strings.TrimSpace(groupID)
	if groupID == "" {
		return nil, domain.ErrInvalidArgument("群组 ID 不能为空")
	}
	reason = strings.TrimSpace(reason)
	if runeLen(reason) > 500 {
		return nil, domain.ErrInvalidArgument("解封说明不能超过 500 个字符")
	}

	nowMs := s.d.Clock.NowMs()
	dto, eventID, memberIDs, err := s.d.Repo.UnbanGroupWithAuditTx(ctx, groupID, admin.ID, reason, nowMs)
	if err != nil {
		return nil, err
	}

	s.d.BannedGroups.Unban(groupID)
	s.d.Hub.SendToUsers(memberIDs, domain.WSFrame{
		Type: "group.unbanned",
		Ts:   nowMs,
		Payload: map[string]any{
			"event_id": eventID,
			"group_id": groupID,
		},
	})
	return dto, nil
}

// ListAuditLogs returns paginated super admin audit logs.
func (s *AdminService) ListAuditLogs(ctx context.Context, admin *domain.User, page, pageSize int) (*ListAuditLogsResult, error) {
	if err := requireSuperAdmin(admin); err != nil {
		return nil, err
	}
	limit, offset := normalizePagination(page, pageSize, 50)

	logs, total, err := s.d.Repo.ListAuditLogs(ctx, limit, offset)
	if err != nil {
		return nil, err
	}
	dtos := make([]domain.AuditLogDTO, 0, len(logs))
	for i := range logs {
		dtos = append(dtos, logs[i].ToDTO())
	}
	return &ListAuditLogsResult{
		Logs:  dtos,
		Total: total,
	}, nil
}

func normalizePagination(page, pageSize, defaultSize int) (limit, offset int) {
	if page < 1 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = defaultSize
	}
	if pageSize > 200 {
		pageSize = 200
	}
	return pageSize, (page - 1) * pageSize
}
