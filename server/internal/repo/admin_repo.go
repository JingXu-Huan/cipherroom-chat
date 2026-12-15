package repo

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"chat-server/internal/domain"
)

func (r *Repository) insertAuditLogTx(ctx context.Context, tx *sql.Tx, adminID, action, targetType, targetID, reason string, metadata any, nowMs int64) error {
	logID, err := newUUIDv7()
	if err != nil {
		return err
	}
	metaJSON, err := marshalJSONString(metadata)
	if err != nil {
		return domain.ErrInternal(err)
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO admin_audit_logs (
			id, admin_id, action, target_type, target_id, reason, metadata_json, created_at_ms
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		logID, adminID, action, targetType, targetID, reason, metaJSON, nowMs,
	)
	if err != nil {
		return domain.ErrInternal(fmt.Errorf("insert admin audit log: %w", err))
	}
	return nil
}

const adminGroupSelect = `
	SELECT g.conversation_id, g.name, g.description, g.owner_id, u.username,
	       (SELECT COUNT(*) FROM conversation_members cm WHERE cm.conversation_id = g.conversation_id) AS member_count,
	       g.status, g.ban_reason, g.banned_at_ms, g.created_at_ms
	FROM groups g
	JOIN users u ON u.id = g.owner_id`

func scanAdminGroupDTO(row interface{ Scan(dest ...any) error }) (*domain.AdminGroupDTO, error) {
	var (
		dto        domain.AdminGroupDTO
		banReason  sql.NullString
		bannedAtMs sql.NullInt64
	)
	err := row.Scan(
		&dto.ID,
		&dto.Name,
		&dto.Description,
		&dto.OwnerID,
		&dto.OwnerUsername,
		&dto.MemberCount,
		&dto.Status,
		&banReason,
		&bannedAtMs,
		&dto.CreatedAtMs,
	)
	if err != nil {
		return nil, err
	}
	dto.BanReason = nullableString(banReason)
	dto.BannedAtMs = nullableInt64(bannedAtMs)
	return &dto, nil
}

func (r *Repository) getAdminGroupByIDQ(ctx context.Context, q queryer, groupID string) (*domain.AdminGroupDTO, error) {
	row := q.QueryRowContext(ctx, adminGroupSelect+` WHERE g.conversation_id = ?`, groupID)
	dto, err := scanAdminGroupDTO(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound("群组不存在")
	}
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("query admin group: %w", err))
	}
	return dto, nil
}

// BanUserWithAuditTx atomically bans the target user, revokes all their sessions, and writes an admin audit log.
func (r *Repository) BanUserWithAuditTx(ctx context.Context, targetUserID, adminID, reason string, untilMs *int64, nowMs int64) (*domain.User, error) {
	var updated *domain.User
	err := r.store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var txErr error
		updated, txErr = r.banUserInTx(ctx, tx, targetUserID, adminID, reason, untilMs, nowMs)
		if txErr != nil {
			return txErr
		}
		return r.insertAuditLogTx(ctx, tx, adminID, "ban_user", "user", targetUserID, reason, map[string]any{
			"banned_until_ms": untilMs,
		}, nowMs)
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// UnbanUserWithAuditTx atomically unbans the target user and writes an admin audit log.
func (r *Repository) UnbanUserWithAuditTx(ctx context.Context, targetUserID, adminID, reason string, nowMs int64) (*domain.User, error) {
	var updated *domain.User
	err := r.store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var txErr error
		updated, txErr = r.unbanUserInTx(ctx, tx, targetUserID, nowMs)
		if txErr != nil {
			return txErr
		}
		return r.insertAuditLogTx(ctx, tx, adminID, "unban_user", "user", targetUserID, reason, map[string]any{}, nowMs)
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// ListAdminGroups returns paginated groups with owner info and member counts for the super admin panel.
func (r *Repository) ListAdminGroups(ctx context.Context, query, status string, limit, offset int) ([]domain.AdminGroupDTO, int, error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > 200 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}

	var conds []string
	var args []any

	if trimmed := strings.TrimSpace(query); trimmed != "" {
		pattern := "%" + escapeLike(strings.ToLower(trimmed)) + "%"
		conds = append(conds, `(LOWER(g.name) LIKE ? ESCAPE '\' OR LOWER(g.conversation_id) LIKE ? ESCAPE '\')`)
		args = append(args, pattern, pattern)
	}
	if trimmed := strings.TrimSpace(status); trimmed != "" {
		conds = append(conds, `g.status = ?`)
		args = append(args, trimmed)
	}

	whereClause := ""
	if len(conds) > 0 {
		whereClause = " WHERE " + strings.Join(conds, " AND ")
	}

	var total int
	if err := r.store.Read.QueryRowContext(ctx, `SELECT COUNT(*) FROM groups g`+whereClause, args...).Scan(&total); err != nil {
		return nil, 0, domain.ErrInternal(fmt.Errorf("count admin groups: %w", err))
	}

	listArgs := append(append([]any(nil), args...), limit, offset)
	rows, err := r.store.Read.QueryContext(
		ctx,
		adminGroupSelect+whereClause+` ORDER BY g.created_at_ms DESC, g.conversation_id DESC LIMIT ? OFFSET ?`,
		listArgs...,
	)
	if err != nil {
		return nil, 0, domain.ErrInternal(fmt.Errorf("list admin groups: %w", err))
	}
	defer rows.Close()

	groups := make([]domain.AdminGroupDTO, 0)
	for rows.Next() {
		dto, scanErr := scanAdminGroupDTO(rows)
		if scanErr != nil {
			return nil, 0, domain.ErrInternal(fmt.Errorf("scan admin group: %w", scanErr))
		}
		groups = append(groups, *dto)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, domain.ErrInternal(fmt.Errorf("iterate admin groups: %w", err))
	}
	return groups, total, nil
}

// BanGroupWithAuditTx atomically bans a group, appends a group.banned event, writes an audit log,
// and returns the updated AdminGroupDTO, eventID, and current member IDs for real-time broadcast.
func (r *Repository) BanGroupWithAuditTx(ctx context.Context, groupID, adminID, reason string, nowMs int64) (*domain.AdminGroupDTO, int64, []string, error) {
	var (
		dto       *domain.AdminGroupDTO
		eventID   int64
		memberIDs []string
	)
	err := r.store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var reasonPtr *string
		if reason != "" {
			reasonPtr = &reason
		}
		res, err := tx.ExecContext(ctx, `
			UPDATE groups
			SET status = ?, ban_reason = ?, banned_at_ms = ?, banned_by = ?, updated_at_ms = ?
			WHERE conversation_id = ?`,
			domain.GroupStatusBanned, reasonPtr, nowMs, adminID, nowMs, groupID,
		)
		if err != nil {
			return domain.ErrInternal(fmt.Errorf("ban group: %w", err))
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return domain.ErrNotFound("群组不存在")
		}
		if _, err := tx.ExecContext(ctx, `UPDATE conversations SET updated_at_ms = ? WHERE id = ?`, nowMs, groupID); err != nil {
			return domain.ErrInternal(fmt.Errorf("touch group conversation on ban: %w", err))
		}

		memberIDs, err = r.listMemberIDsQ(ctx, tx, groupID)
		if err != nil {
			return err
		}

		eventID, err = r.AppendConversationEventTx(ctx, tx, groupID, "group.banned", map[string]any{
			"group_id": groupID,
			"reason":   reason,
		}, nowMs)
		if err != nil {
			return err
		}

		if err := r.insertAuditLogTx(ctx, tx, adminID, "ban_group", "group", groupID, reason, map[string]any{}, nowMs); err != nil {
			return err
		}

		dto, err = r.getAdminGroupByIDQ(ctx, tx, groupID)
		return err
	})
	if err != nil {
		return nil, 0, nil, err
	}
	return dto, eventID, memberIDs, nil
}

// UnbanGroupWithAuditTx atomically unbans a group, appends a group.unbanned event, writes an audit log,
// and returns the updated AdminGroupDTO, eventID, and current member IDs.
func (r *Repository) UnbanGroupWithAuditTx(ctx context.Context, groupID, adminID, reason string, nowMs int64) (*domain.AdminGroupDTO, int64, []string, error) {
	var (
		dto       *domain.AdminGroupDTO
		eventID   int64
		memberIDs []string
	)
	err := r.store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
			UPDATE groups
			SET status = ?, ban_reason = NULL, banned_at_ms = NULL, banned_by = NULL, updated_at_ms = ?
			WHERE conversation_id = ?`,
			domain.GroupStatusActive, nowMs, groupID,
		)
		if err != nil {
			return domain.ErrInternal(fmt.Errorf("unban group: %w", err))
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return domain.ErrNotFound("群组不存在")
		}
		if _, err := tx.ExecContext(ctx, `UPDATE conversations SET updated_at_ms = ? WHERE id = ?`, nowMs, groupID); err != nil {
			return domain.ErrInternal(fmt.Errorf("touch group conversation on unban: %w", err))
		}

		memberIDs, err = r.listMemberIDsQ(ctx, tx, groupID)
		if err != nil {
			return err
		}

		eventID, err = r.AppendConversationEventTx(ctx, tx, groupID, "group.unbanned", map[string]any{
			"group_id": groupID,
		}, nowMs)
		if err != nil {
			return err
		}

		if err := r.insertAuditLogTx(ctx, tx, adminID, "unban_group", "group", groupID, reason, map[string]any{}, nowMs); err != nil {
			return err
		}

		dto, err = r.getAdminGroupByIDQ(ctx, tx, groupID)
		return err
	})
	if err != nil {
		return nil, 0, nil, err
	}
	return dto, eventID, memberIDs, nil
}

// ListAuditLogs returns paginated super admin audit logs ordered newest-first.
func (r *Repository) ListAuditLogs(ctx context.Context, limit, offset int) ([]domain.AuditLog, int, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}

	var total int
	if err := r.store.Read.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_audit_logs`).Scan(&total); err != nil {
		return nil, 0, domain.ErrInternal(fmt.Errorf("count audit logs: %w", err))
	}

	const q = `
		SELECT a.id, a.admin_id, u.username, a.action, a.target_type, a.target_id,
		       a.reason, a.metadata_json, a.created_at_ms
		FROM admin_audit_logs a
		JOIN users u ON u.id = a.admin_id
		ORDER BY a.created_at_ms DESC, a.id DESC
		LIMIT ? OFFSET ?`

	rows, err := r.store.Read.QueryContext(ctx, q, limit, offset)
	if err != nil {
		return nil, 0, domain.ErrInternal(fmt.Errorf("list audit logs: %w", err))
	}
	defer rows.Close()

	logs := make([]domain.AuditLog, 0)
	for rows.Next() {
		var l domain.AuditLog
		if err := rows.Scan(
			&l.ID,
			&l.AdminID,
			&l.AdminUsername,
			&l.Action,
			&l.TargetType,
			&l.TargetID,
			&l.Reason,
			&l.MetadataJSON,
			&l.CreatedAtMs,
		); err != nil {
			return nil, 0, domain.ErrInternal(fmt.Errorf("scan audit log: %w", err))
		}
		logs = append(logs, l)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, domain.ErrInternal(fmt.Errorf("iterate audit logs: %w", err))
	}
	return logs, total, nil
}
