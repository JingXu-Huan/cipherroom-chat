package repo

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"

	"chat-server/internal/domain"
)

const groupSelectCols = `
	conversation_id, name, description, owner_id, join_policy, max_members,
	current_key_epoch, needs_key_rotation, status, ban_reason, banned_at_ms, banned_by,
	created_at_ms, updated_at_ms`

func scanGroup(row interface{ Scan(dest ...any) error }) (*domain.Group, error) {
	var (
		g                domain.Group
		needsKeyRotation int
		banReason        sql.NullString
		bannedAtMs       sql.NullInt64
		bannedBy         sql.NullString
	)
	err := row.Scan(
		&g.ConversationID,
		&g.Name,
		&g.Description,
		&g.OwnerID,
		&g.JoinPolicy,
		&g.MaxMembers,
		&g.CurrentKeyEpoch,
		&needsKeyRotation,
		&g.Status,
		&banReason,
		&bannedAtMs,
		&bannedBy,
		&g.CreatedAtMs,
		&g.UpdatedAtMs,
	)
	if err != nil {
		return nil, err
	}
	g.NeedsKeyRotation = intToBool(needsKeyRotation)
	g.BanReason = nullableString(banReason)
	g.BannedAtMs = nullableInt64(bannedAtMs)
	g.BannedBy = nullableString(bannedBy)
	return &g, nil
}

func (r *Repository) getGroupByIDQ(ctx context.Context, q queryer, groupID string) (*domain.Group, error) {
	row := q.QueryRowContext(ctx, `SELECT `+groupSelectCols+` FROM groups WHERE conversation_id = ?`, groupID)
	g, err := scanGroup(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound("群组不存在")
	}
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("query group: %w", err))
	}
	return g, nil
}

func (r *Repository) listMemberIDsQ(ctx context.Context, q queryer, convID string) ([]string, error) {
	rows, err := q.QueryContext(
		ctx,
		`SELECT user_id FROM conversation_members WHERE conversation_id = ? ORDER BY joined_at_ms ASC, user_id ASC`,
		convID,
	)
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("list member ids: %w", err))
	}
	defer rows.Close()

	ids := make([]string, 0)
	for rows.Next() {
		var uid string
		if err := rows.Scan(&uid); err != nil {
			return nil, domain.ErrInternal(fmt.Errorf("scan member id: %w", err))
		}
		ids = append(ids, uid)
	}
	if err := rows.Err(); err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("iterate member ids: %w", err))
	}
	return ids, nil
}

func (r *Repository) listMembersQ(ctx context.Context, q queryer, convID string) ([]domain.GroupMemberDTO, error) {
	const query = `
		SELECT cm.user_id, u.username, u.display_name, cm.role,
		       cm.last_read_seq, cm.last_read_at_ms, cm.joined_at_ms, u.status
		FROM conversation_members cm
		JOIN users u ON u.id = cm.user_id
		WHERE cm.conversation_id = ?
		ORDER BY CASE cm.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END,
		         cm.joined_at_ms ASC, cm.user_id ASC`

	rows, err := q.QueryContext(ctx, query, convID)
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("list members: %w", err))
	}
	defer rows.Close()

	members := make([]domain.GroupMemberDTO, 0)
	for rows.Next() {
		var (
			m            domain.GroupMemberDTO
			lastReadAtMs sql.NullInt64
		)
		if err := rows.Scan(
			&m.UserID,
			&m.Username,
			&m.DisplayName,
			&m.Role,
			&m.LastReadSeq,
			&lastReadAtMs,
			&m.JoinedAtMs,
			&m.UserStatus,
		); err != nil {
			return nil, domain.ErrInternal(fmt.Errorf("scan member: %w", err))
		}
		m.LastReadAtMs = nullableInt64(lastReadAtMs)
		members = append(members, m)
	}
	if err := rows.Err(); err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("iterate members: %w", err))
	}
	return members, nil
}

// CreateGroupTx atomically creates the conversation, group metadata, initial members (owner + members),
// and records an initial conversation event.
func (r *Repository) CreateGroupTx(ctx context.Context, conv *domain.Conversation, group *domain.Group, initialMemberIDs []string) (int64, error) {
	if conv.ID == "" {
		if group.ConversationID != "" {
			conv.ID = group.ConversationID
		} else {
			id, err := newUUIDv7()
			if err != nil {
				return 0, err
			}
			conv.ID = id
		}
	}
	group.ConversationID = conv.ID
	conv.Type = domain.ConversationTypeGroup
	conv.DirectKey = nil

	if group.JoinPolicy == "" {
		group.JoinPolicy = domain.GroupPolicyApproval
	}
	if group.MaxMembers <= 0 {
		group.MaxMembers = 200
	}
	if group.Status == "" {
		group.Status = domain.GroupStatusActive
	}

	nowMs := conv.CreatedAtMs
	if nowMs == 0 {
		nowMs = group.CreatedAtMs
	}
	if conv.UpdatedAtMs == 0 {
		conv.UpdatedAtMs = nowMs
	}
	if group.CreatedAtMs == 0 {
		group.CreatedAtMs = nowMs
	}
	if group.UpdatedAtMs == 0 {
		group.UpdatedAtMs = nowMs
	}

	otherMembers := make([]string, 0, len(initialMemberIDs))
	seen := map[string]struct{}{group.OwnerID: {}}
	for _, uid := range initialMemberIDs {
		if uid == "" {
			continue
		}
		if _, ok := seen[uid]; ok {
			continue
		}
		seen[uid] = struct{}{}
		otherMembers = append(otherMembers, uid)
	}

	if 1+len(otherMembers) > group.MaxMembers {
		return 0, domain.ErrInvalidArgument("初始群成员数量超过上限")
	}

	var eventID int64
	err := r.store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO conversations (id, type, direct_key, last_seq, created_at_ms, updated_at_ms)
			VALUES (?, ?, NULL, ?, ?, ?)`,
			conv.ID, conv.Type, conv.LastSeq, conv.CreatedAtMs, conv.UpdatedAtMs,
		); err != nil {
			if isUniqueConstraintErr(err) {
				return domain.ErrConflict(domain.CodeConflict, "群组 ID 已存在")
			}
			return domain.ErrInternal(fmt.Errorf("insert group conversation: %w", err))
		}

		if _, err := tx.ExecContext(ctx, `
			INSERT INTO groups (
				conversation_id, name, description, owner_id, join_policy, max_members,
				current_key_epoch, needs_key_rotation, status, ban_reason, banned_at_ms, banned_by,
				created_at_ms, updated_at_ms
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			group.ConversationID,
			group.Name,
			group.Description,
			group.OwnerID,
			group.JoinPolicy,
			group.MaxMembers,
			group.CurrentKeyEpoch,
			boolToInt(group.NeedsKeyRotation),
			group.Status,
			group.BanReason,
			group.BannedAtMs,
			group.BannedBy,
			group.CreatedAtMs,
			group.UpdatedAtMs,
		); err != nil {
			if isForeignKeyConstraintErr(err) {
				return domain.ErrNotFound("群主用户不存在")
			}
			return domain.ErrInternal(fmt.Errorf("insert group: %w", err))
		}

		if _, err := tx.ExecContext(ctx, `
			INSERT INTO conversation_members (conversation_id, user_id, role, last_read_seq, joined_at_ms)
			VALUES (?, ?, ?, 0, ?)`,
			conv.ID, group.OwnerID, domain.MemberRoleOwner, nowMs,
		); err != nil {
			return domain.ErrInternal(fmt.Errorf("insert group owner member: %w", err))
		}

		for _, uid := range otherMembers {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO conversation_members (conversation_id, user_id, role, last_read_seq, joined_at_ms)
				VALUES (?, ?, ?, 0, ?)`,
				conv.ID, uid, domain.MemberRoleMember, nowMs,
			); err != nil {
				if isForeignKeyConstraintErr(err) {
					return domain.ErrNotFound("存在无效的群成员用户")
				}
				return domain.ErrInternal(fmt.Errorf("insert initial group member: %w", err))
			}
		}

		var evErr error
		eventID, evErr = r.AppendConversationEventTx(ctx, tx, conv.ID, "group.updated", map[string]any{
			"group_id": conv.ID,
			"action":   "created",
			"owner_id": group.OwnerID,
		}, nowMs)
		return evErr
	})
	if err != nil {
		return 0, err
	}
	return eventID, nil
}

// GetGroupByID retrieves a group record by its conversation_id.
func (r *Repository) GetGroupByID(ctx context.Context, groupID string) (*domain.Group, error) {
	return r.getGroupByIDQ(ctx, r.store.Read, groupID)
}

// GetGroupDetail retrieves full group metadata along with all members.
func (r *Repository) GetGroupDetail(ctx context.Context, groupID string) (*domain.GroupDetailDTO, error) {
	g, err := r.getGroupByIDQ(ctx, r.store.Read, groupID)
	if err != nil {
		return nil, err
	}
	members, err := r.listMembersQ(ctx, r.store.Read, groupID)
	if err != nil {
		return nil, err
	}
	return &domain.GroupDetailDTO{
		ID:               g.ConversationID,
		Name:             g.Name,
		Description:      g.Description,
		OwnerID:          g.OwnerID,
		JoinPolicy:       g.JoinPolicy,
		MaxMembers:       g.MaxMembers,
		CurrentKeyEpoch:  g.CurrentKeyEpoch,
		NeedsKeyRotation: g.NeedsKeyRotation,
		Status:           g.Status,
		BanReason:        g.BanReason,
		CreatedAtMs:      g.CreatedAtMs,
		Members:          members,
	}, nil
}

// UpdateGroupInfo updates a group's name, description, and join_policy and records a group.updated event.
func (r *Repository) UpdateGroupInfo(ctx context.Context, groupID, name, description, joinPolicy string, nowMs int64) (int64, error) {
	if joinPolicy != domain.GroupPolicyOpen && joinPolicy != domain.GroupPolicyApproval && joinPolicy != domain.GroupPolicyInviteOnly {
		return 0, domain.ErrInvalidArgument("无效的入群策略")
	}
	var eventID int64
	err := r.store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
			UPDATE groups
			SET name = ?, description = ?, join_policy = ?, updated_at_ms = ?
			WHERE conversation_id = ?`,
			name, description, joinPolicy, nowMs, groupID,
		)
		if err != nil {
			return domain.ErrInternal(fmt.Errorf("update group info: %w", err))
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return domain.ErrNotFound("群组不存在")
		}
		if _, err := tx.ExecContext(ctx, `UPDATE conversations SET updated_at_ms = ? WHERE id = ?`, nowMs, groupID); err != nil {
			return domain.ErrInternal(fmt.Errorf("touch group conversation: %w", err))
		}
		eventID, err = r.AppendConversationEventTx(ctx, tx, groupID, "group.updated", map[string]any{
			"group_id": groupID,
		}, nowMs)
		return err
	})
	if err != nil {
		return 0, err
	}
	return eventID, nil
}

// ListAllBannedGroups returns all currently banned groups (for warming in-memory cache on startup).
func (r *Repository) ListAllBannedGroups(ctx context.Context) ([]*domain.Group, error) {
	rows, err := r.store.Read.QueryContext(
		ctx,
		`SELECT `+groupSelectCols+` FROM groups WHERE status = ?`,
		domain.GroupStatusBanned,
	)
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("list banned groups: %w", err))
	}
	defer rows.Close()

	out := make([]*domain.Group, 0)
	for rows.Next() {
		g, err := scanGroup(rows)
		if err != nil {
			return nil, domain.ErrInternal(fmt.Errorf("scan banned group: %w", err))
		}
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("iterate banned groups: %w", err))
	}
	return out, nil
}

// IsConversationMember reports whether userID is currently a member of convID.
func (r *Repository) IsConversationMember(ctx context.Context, convID, userID string) (bool, error) {
	var exists int
	err := r.store.Read.QueryRowContext(
		ctx,
		`SELECT EXISTS(SELECT 1 FROM conversation_members WHERE conversation_id = ? AND user_id = ?)`,
		convID, userID,
	).Scan(&exists)
	if err != nil {
		return false, domain.ErrInternal(fmt.Errorf("check conversation membership: %w", err))
	}
	return exists == 1, nil
}

// GetMember returns a single conversation_members record.
func (r *Repository) GetMember(ctx context.Context, convID, userID string) (*domain.ConversationMember, error) {
	const q = `
		SELECT conversation_id, user_id, role, last_read_seq, last_read_at_ms, joined_at_ms
		FROM conversation_members
		WHERE conversation_id = ? AND user_id = ?`

	var (
		m            domain.ConversationMember
		lastReadAtMs sql.NullInt64
	)
	err := r.store.Read.QueryRowContext(ctx, q, convID, userID).Scan(
		&m.ConversationID,
		&m.UserID,
		&m.Role,
		&m.LastReadSeq,
		&lastReadAtMs,
		&m.JoinedAtMs,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound("非会话成员")
	}
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("get conversation member: %w", err))
	}
	m.LastReadAtMs = nullableInt64(lastReadAtMs)
	return &m, nil
}

// ListMemberIDs returns all member user IDs in a conversation.
func (r *Repository) ListMemberIDs(ctx context.Context, convID string) ([]string, error) {
	return r.listMemberIDsQ(ctx, r.store.Read, convID)
}

// ListMembers returns detailed member info for all members in a conversation.
func (r *Repository) ListMembers(ctx context.Context, convID string) ([]domain.GroupMemberDTO, error) {
	return r.listMembersQ(ctx, r.store.Read, convID)
}

// AddGroupMembersTx adds new members to a group (enforcing max_members), marks needs_key_rotation=1,
// and appends group.member_changed events.
func (r *Repository) AddGroupMembersTx(ctx context.Context, groupID string, userIDs []string, nowMs int64) ([]string, int64, error) {
	deduped := dedupeStrings(userIDs)
	if len(deduped) == 0 {
		return []string{}, 0, nil
	}

	var (
		added   []string
		eventID int64
	)
	err := r.store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		g, err := r.getGroupByIDQ(ctx, tx, groupID)
		if err != nil {
			return err
		}
		if g.Status == domain.GroupStatusBanned {
			return domain.NewAppError(http.StatusForbidden, domain.CodeGroupBanned, "群组已被封禁")
		}
		if g.Status == domain.GroupStatusDisbanded {
			return domain.ErrForbidden("群组已解散")
		}

		existingIDs, err := r.listMemberIDsQ(ctx, tx, groupID)
		if err != nil {
			return err
		}
		existingSet := make(map[string]struct{}, len(existingIDs))
		for _, id := range existingIDs {
			existingSet[id] = struct{}{}
		}

		toAdd := make([]string, 0, len(deduped))
		for _, uid := range deduped {
			if _, exists := existingSet[uid]; !exists {
				toAdd = append(toAdd, uid)
			}
		}
		if len(toAdd) == 0 {
			added = []string{}
			return nil
		}

		if len(existingIDs)+len(toAdd) > g.MaxMembers {
			return domain.ErrConflict(domain.CodeConflict, "群成员数量已达上限")
		}

		for _, uid := range toAdd {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO conversation_members (conversation_id, user_id, role, last_read_seq, joined_at_ms)
				VALUES (?, ?, ?, 0, ?)`,
				groupID, uid, domain.MemberRoleMember, nowMs,
			); err != nil {
				if isForeignKeyConstraintErr(err) {
					return domain.ErrNotFound("目标用户不存在")
				}
				return domain.ErrInternal(fmt.Errorf("add group member: %w", err))
			}
		}

		if _, err := tx.ExecContext(
			ctx,
			`UPDATE groups SET needs_key_rotation = 1, updated_at_ms = ? WHERE conversation_id = ?`,
			nowMs, groupID,
		); err != nil {
			return domain.ErrInternal(fmt.Errorf("mark needs_key_rotation: %w", err))
		}
		if _, err := tx.ExecContext(ctx, `UPDATE conversations SET updated_at_ms = ? WHERE id = ?`, nowMs, groupID); err != nil {
			return domain.ErrInternal(fmt.Errorf("touch group conversation: %w", err))
		}

		for _, uid := range toAdd {
			evID, evErr := r.AppendConversationEventTx(ctx, tx, groupID, "group.member_changed", map[string]any{
				"group_id":           groupID,
				"action":             "joined",
				"user_id":            uid,
				"needs_key_rotation": true,
			}, nowMs)
			if evErr != nil {
				return evErr
			}
			eventID = evID
		}
		added = toAdd
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return added, eventID, nil
}

// RemoveGroupMemberTx removes a member from a group, marks needs_key_rotation=1, and appends a group.member_changed event.
func (r *Repository) RemoveGroupMemberTx(ctx context.Context, groupID, userID, action string, nowMs int64) (int64, error) {
	if action == "" {
		action = "removed"
	}
	var eventID int64
	err := r.store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(
			ctx,
			`DELETE FROM conversation_members WHERE conversation_id = ? AND user_id = ?`,
			groupID, userID,
		)
		if err != nil {
			return domain.ErrInternal(fmt.Errorf("remove group member: %w", err))
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return domain.ErrNotFound("成员不在该群中")
		}

		if _, err := tx.ExecContext(
			ctx,
			`UPDATE groups SET needs_key_rotation = 1, updated_at_ms = ? WHERE conversation_id = ?`,
			nowMs, groupID,
		); err != nil {
			return domain.ErrInternal(fmt.Errorf("mark needs_key_rotation on remove: %w", err))
		}
		if _, err := tx.ExecContext(ctx, `UPDATE conversations SET updated_at_ms = ? WHERE id = ?`, nowMs, groupID); err != nil {
			return domain.ErrInternal(fmt.Errorf("touch group conversation on remove: %w", err))
		}

		eventID, err = r.AppendConversationEventTx(ctx, tx, groupID, "group.member_changed", map[string]any{
			"group_id":           groupID,
			"action":             action,
			"user_id":            userID,
			"needs_key_rotation": true,
		}, nowMs)
		return err
	})
	if err != nil {
		return 0, err
	}
	return eventID, nil
}

// UpdateMemberRole updates a member's role (e.g., admin / member) and records a group.updated event.
func (r *Repository) UpdateMemberRole(ctx context.Context, groupID, userID, role string, nowMs int64) (int64, error) {
	if role != domain.MemberRoleOwner && role != domain.MemberRoleAdmin && role != domain.MemberRoleMember {
		return 0, domain.ErrInvalidArgument("无效的群成员角色")
	}
	var eventID int64
	err := r.store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(
			ctx,
			`UPDATE conversation_members SET role = ? WHERE conversation_id = ? AND user_id = ?`,
			role, groupID, userID,
		)
		if err != nil {
			return domain.ErrInternal(fmt.Errorf("update member role: %w", err))
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return domain.ErrNotFound("成员不在该群中")
		}
		if _, err := tx.ExecContext(ctx, `UPDATE groups SET updated_at_ms = ? WHERE conversation_id = ?`, nowMs, groupID); err != nil {
			return domain.ErrInternal(fmt.Errorf("touch group on role change: %w", err))
		}
		eventID, err = r.AppendConversationEventTx(ctx, tx, groupID, "group.updated", map[string]any{
			"group_id": groupID,
			"action":   "role_changed",
			"user_id":  userID,
			"role":     role,
		}, nowMs)
		return err
	})
	if err != nil {
		return 0, err
	}
	return eventID, nil
}

// TransferGroupOwnerTx atomically transfers group ownership from oldOwnerID to newOwnerID.
func (r *Repository) TransferGroupOwnerTx(ctx context.Context, groupID, oldOwnerID, newOwnerID string, nowMs int64) (int64, error) {
	var eventID int64
	err := r.store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		g, err := r.getGroupByIDQ(ctx, tx, groupID)
		if err != nil {
			return err
		}
		if g.OwnerID != oldOwnerID {
			return domain.ErrForbidden("仅群主可转让群组")
		}

		var exists int
		if err := tx.QueryRowContext(
			ctx,
			`SELECT EXISTS(SELECT 1 FROM conversation_members WHERE conversation_id = ? AND user_id = ?)`,
			groupID, newOwnerID,
		).Scan(&exists); err != nil {
			return domain.ErrInternal(fmt.Errorf("check new owner membership: %w", err))
		}
		if exists == 0 {
			return domain.ErrNotFound("新群主不是该群成员")
		}

		if _, err := tx.ExecContext(
			ctx,
			`UPDATE conversation_members SET role = ? WHERE conversation_id = ? AND user_id = ?`,
			domain.MemberRoleMember, groupID, oldOwnerID,
		); err != nil {
			return domain.ErrInternal(fmt.Errorf("demote old owner: %w", err))
		}
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE conversation_members SET role = ? WHERE conversation_id = ? AND user_id = ?`,
			domain.MemberRoleOwner, groupID, newOwnerID,
		); err != nil {
			return domain.ErrInternal(fmt.Errorf("promote new owner: %w", err))
		}
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE groups SET owner_id = ?, updated_at_ms = ? WHERE conversation_id = ?`,
			newOwnerID, nowMs, groupID,
		); err != nil {
			return domain.ErrInternal(fmt.Errorf("update group owner: %w", err))
		}
		if _, err := tx.ExecContext(ctx, `UPDATE conversations SET updated_at_ms = ? WHERE id = ?`, nowMs, groupID); err != nil {
			return domain.ErrInternal(fmt.Errorf("touch group conversation on transfer: %w", err))
		}

		eventID, err = r.AppendConversationEventTx(ctx, tx, groupID, "group.updated", map[string]any{
			"group_id":     groupID,
			"action":       "owner_transferred",
			"old_owner_id": oldOwnerID,
			"new_owner_id": newOwnerID,
		}, nowMs)
		return err
	})
	if err != nil {
		return 0, err
	}
	return eventID, nil
}

// DisbandGroupTx marks a group as disbanded, records a group.updated event, and returns current member IDs for broadcast.
func (r *Repository) DisbandGroupTx(ctx context.Context, groupID string, nowMs int64) (int64, []string, error) {
	var (
		eventID   int64
		memberIDs []string
	)
	err := r.store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(
			ctx,
			`UPDATE groups SET status = ?, updated_at_ms = ? WHERE conversation_id = ?`,
			domain.GroupStatusDisbanded, nowMs, groupID,
		)
		if err != nil {
			return domain.ErrInternal(fmt.Errorf("disband group: %w", err))
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return domain.ErrNotFound("群组不存在")
		}
		if _, err := tx.ExecContext(ctx, `UPDATE conversations SET updated_at_ms = ? WHERE id = ?`, nowMs, groupID); err != nil {
			return domain.ErrInternal(fmt.Errorf("touch group conversation on disband: %w", err))
		}

		memberIDs, err = r.listMemberIDsQ(ctx, tx, groupID)
		if err != nil {
			return err
		}

		eventID, err = r.AppendConversationEventTx(ctx, tx, groupID, "group.updated", map[string]any{
			"group_id": groupID,
			"action":   "disbanded",
		}, nowMs)
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	return eventID, memberIDs, nil
}

const groupJoinReqJoinSelect = `
	SELECT r.id, r.group_id, r.user_id, u.username, u.display_name,
	       r.inviter_id, r.note, r.status, r.reviewed_by, r.created_at_ms, r.updated_at_ms
	FROM group_join_requests r
	JOIN users u ON u.id = r.user_id`

func scanGroupJoinRequest(row interface{ Scan(dest ...any) error }) (*domain.GroupJoinRequest, error) {
	var (
		req        domain.GroupJoinRequest
		inviterID  sql.NullString
		reviewedBy sql.NullString
	)
	err := row.Scan(
		&req.ID,
		&req.GroupID,
		&req.UserID,
		&req.Username,
		&req.DisplayName,
		&inviterID,
		&req.Note,
		&req.Status,
		&reviewedBy,
		&req.CreatedAtMs,
		&req.UpdatedAtMs,
	)
	if err != nil {
		return nil, err
	}
	req.InviterID = nullableString(inviterID)
	req.ReviewedBy = nullableString(reviewedBy)
	return &req, nil
}

func (r *Repository) getGroupJoinRequestByIDQ(ctx context.Context, q queryer, reqID string) (*domain.GroupJoinRequest, error) {
	row := q.QueryRowContext(ctx, groupJoinReqJoinSelect+` WHERE r.id = ?`, reqID)
	req, err := scanGroupJoinRequest(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound("入群申请不存在")
	}
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("query group join request: %w", err))
	}
	return req, nil
}

// CreateGroupJoinRequest inserts a new pending group join request and returns the hydrated record.
func (r *Repository) CreateGroupJoinRequest(ctx context.Context, req *domain.GroupJoinRequest) (*domain.GroupJoinRequest, error) {
	if req.ID == "" {
		id, err := newUUIDv7()
		if err != nil {
			return nil, err
		}
		req.ID = id
	}
	if req.Status == "" {
		req.Status = domain.GroupReqPending
	}

	var created *domain.GroupJoinRequest
	err := r.store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		const q = `
			INSERT INTO group_join_requests (
				id, group_id, user_id, inviter_id, note, status, reviewed_by, created_at_ms, updated_at_ms
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
		if _, err := tx.ExecContext(ctx, q,
			req.ID,
			req.GroupID,
			req.UserID,
			req.InviterID,
			req.Note,
			req.Status,
			req.ReviewedBy,
			req.CreatedAtMs,
			req.UpdatedAtMs,
		); err != nil {
			if isUniqueConstraintErr(err) {
				return domain.ErrConflict(domain.CodeConflict, "已提交过入群申请，请等待审批")
			}
			if isForeignKeyConstraintErr(err) {
				return domain.ErrNotFound("群组或用户不存在")
			}
			return domain.ErrInternal(fmt.Errorf("create group join request: %w", err))
		}
		var txErr error
		created, txErr = r.getGroupJoinRequestByIDQ(ctx, tx, req.ID)
		return txErr
	})
	if err != nil {
		return nil, err
	}
	return created, nil
}

// GetGroupJoinRequestByID fetches a group join request with applicant details.
func (r *Repository) GetGroupJoinRequestByID(ctx context.Context, reqID string) (*domain.GroupJoinRequest, error) {
	return r.getGroupJoinRequestByIDQ(ctx, r.store.Read, reqID)
}

// ListPendingGroupJoinRequests lists pending join requests for a group.
func (r *Repository) ListPendingGroupJoinRequests(ctx context.Context, groupID string) ([]domain.GroupJoinRequest, error) {
	rows, err := r.store.Read.QueryContext(
		ctx,
		groupJoinReqJoinSelect+` WHERE r.group_id = ? AND r.status = ? ORDER BY r.created_at_ms ASC, r.id ASC`,
		groupID, domain.GroupReqPending,
	)
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("list pending group join requests: %w", err))
	}
	defer rows.Close()

	reqs := make([]domain.GroupJoinRequest, 0)
	for rows.Next() {
		item, err := scanGroupJoinRequest(rows)
		if err != nil {
			return nil, domain.ErrInternal(fmt.Errorf("scan group join request: %w", err))
		}
		reqs = append(reqs, *item)
	}
	if err := rows.Err(); err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("iterate group join requests: %w", err))
	}
	return reqs, nil
}

// ReviewGroupJoinRequestTx approves or rejects a pending group join request.
// On accept, atomically adds the applicant as a member, sets needs_key_rotation=1, and writes a group.member_changed event.
func (r *Repository) ReviewGroupJoinRequestTx(ctx context.Context, reqID, groupID, reviewerID, action string, nowMs int64) (*domain.GroupJoinRequest, int64, error) {
	if action != "accept" && action != "reject" {
		return nil, 0, domain.ErrInvalidArgument("无效的审批动作")
	}

	var (
		updated *domain.GroupJoinRequest
		eventID int64
	)
	err := r.store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		req, err := r.getGroupJoinRequestByIDQ(ctx, tx, reqID)
		if err != nil {
			return err
		}
		if req.GroupID != groupID {
			return domain.ErrNotFound("入群申请不存在")
		}
		if req.Status != domain.GroupReqPending {
			return domain.ErrConflict(domain.CodeConflict, "该入群申请已被处理")
		}

		if action == "accept" {
			g, err := r.getGroupByIDQ(ctx, tx, groupID)
			if err != nil {
				return err
			}
			if g.Status == domain.GroupStatusBanned {
				return domain.NewAppError(http.StatusForbidden, domain.CodeGroupBanned, "群组已被封禁")
			}
			if g.Status == domain.GroupStatusDisbanded {
				return domain.ErrForbidden("群组已解散")
			}

			var alreadyMember int
			if err := tx.QueryRowContext(
				ctx,
				`SELECT EXISTS(SELECT 1 FROM conversation_members WHERE conversation_id = ? AND user_id = ?)`,
				groupID, req.UserID,
			).Scan(&alreadyMember); err != nil {
				return domain.ErrInternal(fmt.Errorf("check applicant membership: %w", err))
			}

			if alreadyMember == 0 {
				var memberCount int
				if err := tx.QueryRowContext(
					ctx,
					`SELECT COUNT(*) FROM conversation_members WHERE conversation_id = ?`,
					groupID,
				).Scan(&memberCount); err != nil {
					return domain.ErrInternal(fmt.Errorf("count group members: %w", err))
				}
				if memberCount+1 > g.MaxMembers {
					return domain.ErrConflict(domain.CodeConflict, "群成员数量已达上限")
				}

				if _, err := tx.ExecContext(ctx, `
					INSERT INTO conversation_members (conversation_id, user_id, role, last_read_seq, joined_at_ms)
					VALUES (?, ?, ?, 0, ?)`,
					groupID, req.UserID, domain.MemberRoleMember, nowMs,
				); err != nil {
					return domain.ErrInternal(fmt.Errorf("insert approved member: %w", err))
				}

				if _, err := tx.ExecContext(
					ctx,
					`UPDATE groups SET needs_key_rotation = 1, updated_at_ms = ? WHERE conversation_id = ?`,
					nowMs, groupID,
				); err != nil {
					return domain.ErrInternal(fmt.Errorf("mark needs_key_rotation on approve: %w", err))
				}
				if _, err := tx.ExecContext(ctx, `UPDATE conversations SET updated_at_ms = ? WHERE id = ?`, nowMs, groupID); err != nil {
					return domain.ErrInternal(fmt.Errorf("touch conversation on approve: %w", err))
				}

				eventID, err = r.AppendConversationEventTx(ctx, tx, groupID, "group.member_changed", map[string]any{
					"group_id":           groupID,
					"action":             "joined",
					"user_id":            req.UserID,
					"needs_key_rotation": true,
				}, nowMs)
				if err != nil {
					return err
				}
			}

			if _, err := tx.ExecContext(
				ctx,
				`UPDATE group_join_requests SET status = ?, reviewed_by = ?, updated_at_ms = ? WHERE id = ?`,
				domain.GroupReqAccepted, reviewerID, nowMs, reqID,
			); err != nil {
				return domain.ErrInternal(fmt.Errorf("mark join request accepted: %w", err))
			}
		} else {
			if _, err := tx.ExecContext(
				ctx,
				`UPDATE group_join_requests SET status = ?, reviewed_by = ?, updated_at_ms = ? WHERE id = ?`,
				domain.GroupReqRejected, reviewerID, nowMs, reqID,
			); err != nil {
				return domain.ErrInternal(fmt.Errorf("mark join request rejected: %w", err))
			}
		}

		updated, err = r.getGroupJoinRequestByIDQ(ctx, tx, reqID)
		return err
	})
	if err != nil {
		return nil, 0, err
	}
	return updated, eventID, nil
}

// RotateGroupKeysTx atomically validates optimistic epoch lock (current_key_epoch == expectedEpoch),
// verifies that envelopes cover the exact current member set with no missing members or non-members,
// stores all envelopes for key_epoch = expectedEpoch + 1, clears needs_key_rotation, and logs group.key_rotated.
func (r *Repository) RotateGroupKeysTx(ctx context.Context, groupID string, expectedEpoch int, senderID string, envelopes []domain.GroupKeyEnvelope, nowMs int64) (int, int64, error) {
	var (
		newEpoch int
		eventID  int64
	)

	err := r.store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		g, err := r.getGroupByIDQ(ctx, tx, groupID)
		if err != nil {
			return err
		}
		if g.Status == domain.GroupStatusBanned {
			return domain.NewAppError(http.StatusForbidden, domain.CodeGroupBanned, "群组已被封禁")
		}
		if g.Status == domain.GroupStatusDisbanded {
			return domain.ErrForbidden("群组已解散")
		}

		if g.CurrentKeyEpoch != expectedEpoch {
			return domain.ErrConflict(domain.CodeConflict, "群密钥纪元已变更，请刷新后重试").WithDetails(map[string]any{
				"current_key_epoch": g.CurrentKeyEpoch,
				"expected_epoch":    expectedEpoch,
			})
		}

		memberIDs, err := r.listMemberIDsQ(ctx, tx, groupID)
		if err != nil {
			return err
		}
		memberSet := make(map[string]struct{}, len(memberIDs))
		for _, uid := range memberIDs {
			memberSet[uid] = struct{}{}
		}
		if _, ok := memberSet[senderID]; !ok {
			return domain.ErrForbidden("非群成员无权轮换群密钥")
		}

		seenRecipients := make(map[string]struct{}, len(envelopes))
		for _, env := range envelopes {
			if _, isMember := memberSet[env.RecipientUserID]; !isMember {
				return domain.ErrConflict(domain.CodeConflict, "群密钥信封包含非当前群成员").WithDetails(map[string]any{
					"non_member_user_id": env.RecipientUserID,
				})
			}
			if _, dup := seenRecipients[env.RecipientUserID]; dup {
				return domain.ErrInvalidArgument("群密钥信封存在重复接收成员")
			}
			seenRecipients[env.RecipientUserID] = struct{}{}
		}
		if len(seenRecipients) != len(memberSet) {
			return domain.ErrConflict(domain.CodeConflict, "群密钥信封未覆盖全部当前群成员").WithDetails(map[string]any{
				"expected_member_count": len(memberSet),
				"provided_count":        len(seenRecipients),
			})
		}

		newEpoch = expectedEpoch + 1
		const insertEnvSQL = `
			INSERT INTO group_key_envelopes (
				group_id, key_epoch, recipient_user_id, recipient_key_version, sender_user_id,
				ephemeral_pub, encrypted_group_key, nonce, signature, created_at_ms
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

		for _, env := range envelopes {
			keyVer := env.RecipientKeyVersion
			if keyVer <= 0 {
				keyVer = 1
			}
			if _, err := tx.ExecContext(ctx, insertEnvSQL,
				groupID,
				newEpoch,
				env.RecipientUserID,
				keyVer,
				senderID,
				env.EphemeralPub,
				env.EncryptedGroupKey,
				env.Nonce,
				env.Signature,
				nowMs,
			); err != nil {
				if isUniqueConstraintErr(err) {
					return domain.ErrConflict(domain.CodeConflict, "该纪元群密钥信封已存在")
				}
				return domain.ErrInternal(fmt.Errorf("insert group key envelope: %w", err))
			}
		}

		res, err := tx.ExecContext(ctx, `
			UPDATE groups
			SET current_key_epoch = ?, needs_key_rotation = 0, updated_at_ms = ?
			WHERE conversation_id = ? AND current_key_epoch = ?`,
			newEpoch, nowMs, groupID, expectedEpoch,
		)
		if err != nil {
			return domain.ErrInternal(fmt.Errorf("update group key epoch: %w", err))
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return domain.ErrConflict(domain.CodeConflict, "群密钥纪元冲突")
		}

		if _, err := tx.ExecContext(ctx, `UPDATE conversations SET updated_at_ms = ? WHERE id = ?`, nowMs, groupID); err != nil {
			return domain.ErrInternal(fmt.Errorf("touch conversation on key rotation: %w", err))
		}

		eventID, err = r.AppendConversationEventTx(ctx, tx, groupID, "group.key_rotated", map[string]any{
			"group_id":       groupID,
			"key_epoch":      newEpoch,
			"sender_user_id": senderID,
		}, nowMs)
		return err
	})
	if err != nil {
		return 0, 0, err
	}
	return newEpoch, eventID, nil
}

// ListGroupKeyEnvelopesForUser fetches all sealed group key envelopes addressed to userID with key_epoch > afterEpoch.
func (r *Repository) ListGroupKeyEnvelopesForUser(ctx context.Context, groupID, userID string, afterEpoch int) ([]domain.GroupKeyEnvelope, error) {
	const q = `
		SELECT group_id, key_epoch, recipient_user_id, recipient_key_version, sender_user_id,
		       ephemeral_pub, encrypted_group_key, nonce, signature, created_at_ms
		FROM group_key_envelopes
		WHERE group_id = ? AND recipient_user_id = ? AND key_epoch > ?
		ORDER BY key_epoch ASC`

	rows, err := r.store.Read.QueryContext(ctx, q, groupID, userID, afterEpoch)
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("list group key envelopes: %w", err))
	}
	defer rows.Close()

	envs := make([]domain.GroupKeyEnvelope, 0)
	for rows.Next() {
		var e domain.GroupKeyEnvelope
		if err := rows.Scan(
			&e.GroupID,
			&e.KeyEpoch,
			&e.RecipientUserID,
			&e.RecipientKeyVersion,
			&e.SenderUserID,
			&e.EphemeralPub,
			&e.EncryptedGroupKey,
			&e.Nonce,
			&e.Signature,
			&e.CreatedAtMs,
		); err != nil {
			return nil, domain.ErrInternal(fmt.Errorf("scan group key envelope: %w", err))
		}
		envs = append(envs, e)
	}
	if err := rows.Err(); err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("iterate group key envelopes: %w", err))
	}
	return envs, nil
}
