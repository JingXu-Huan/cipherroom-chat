package repo

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"chat-server/internal/domain"
)

const userSelectCols = `
	id, username, username_lower, display_name, auth_salt, password_hash,
	system_role, key_initialized, status, ban_reason, banned_until_ms, banned_by,
	created_at_ms, updated_at_ms`

func scanUser(row interface{ Scan(dest ...any) error }) (*domain.User, error) {
	var (
		u              domain.User
		keyInitialized int
		banReason      sql.NullString
		bannedUntilMs  sql.NullInt64
		bannedBy       sql.NullString
	)
	err := row.Scan(
		&u.ID,
		&u.Username,
		&u.UsernameLower,
		&u.DisplayName,
		&u.AuthSalt,
		&u.PasswordHash,
		&u.SystemRole,
		&keyInitialized,
		&u.Status,
		&banReason,
		&bannedUntilMs,
		&bannedBy,
		&u.CreatedAtMs,
		&u.UpdatedAtMs,
	)
	if err != nil {
		return nil, err
	}
	u.KeyInitialized = intToBool(keyInitialized)
	u.BanReason = nullableString(banReason)
	u.BannedUntilMs = nullableInt64(bannedUntilMs)
	u.BannedBy = nullableString(bannedBy)
	return &u, nil
}

func (r *Repository) getUserByIDQ(ctx context.Context, q queryer, id string) (*domain.User, error) {
	row := q.QueryRowContext(ctx, `SELECT `+userSelectCols+` FROM users WHERE id = ?`, id)
	u, err := scanUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound("用户不存在")
	}
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("query user by id: %w", err))
	}
	return u, nil
}

// CreateUser inserts a new user record.
func (r *Repository) CreateUser(ctx context.Context, u *domain.User) error {
	if u.ID == "" {
		id, err := newUUIDv7()
		if err != nil {
			return err
		}
		u.ID = id
	}
	if u.UsernameLower == "" {
		u.UsernameLower = strings.ToLower(u.Username)
	}
	if u.SystemRole == "" {
		u.SystemRole = domain.RoleUser
	}
	if u.Status == "" {
		u.Status = domain.UserStatusActive
	}

	const q = `
		INSERT INTO users (
			id, username, username_lower, display_name, auth_salt, password_hash,
			system_role, key_initialized, status, ban_reason, banned_until_ms, banned_by,
			created_at_ms, updated_at_ms
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	_, err := r.store.Write.ExecContext(ctx, q,
		u.ID,
		u.Username,
		u.UsernameLower,
		u.DisplayName,
		u.AuthSalt,
		u.PasswordHash,
		u.SystemRole,
		boolToInt(u.KeyInitialized),
		u.Status,
		u.BanReason,
		u.BannedUntilMs,
		u.BannedBy,
		u.CreatedAtMs,
		u.UpdatedAtMs,
	)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return domain.ErrConflict(domain.CodeDuplicateUsername, "用户名已被占用")
		}
		return domain.ErrInternal(fmt.Errorf("create user: %w", err))
	}
	return nil
}

// GetUserByID fetches a user by ID from the read pool.
func (r *Repository) GetUserByID(ctx context.Context, id string) (*domain.User, error) {
	return r.getUserByIDQ(ctx, r.store.Read, id)
}

// GetUserByUsernameLower fetches a user by case-insensitive username from the read pool.
func (r *Repository) GetUserByUsernameLower(ctx context.Context, usernameLower string) (*domain.User, error) {
	lower := strings.ToLower(usernameLower)
	row := r.store.Read.QueryRowContext(ctx, `SELECT `+userSelectCols+` FROM users WHERE username_lower = ?`, lower)
	u, err := scanUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound("用户不存在")
	}
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("query user by username_lower: %w", err))
	}
	return u, nil
}

// ListUsers returns paginated users filtered by optional search query and status, along with total count.
func (r *Repository) ListUsers(ctx context.Context, query, status string, limit, offset int) ([]*domain.User, int, error) {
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
		conds = append(conds, `(username_lower LIKE ? ESCAPE '\' OR LOWER(display_name) LIKE ? ESCAPE '\')`)
		args = append(args, pattern, pattern)
	}
	if trimmed := strings.TrimSpace(status); trimmed != "" {
		conds = append(conds, `status = ?`)
		args = append(args, trimmed)
	}

	whereClause := ""
	if len(conds) > 0 {
		whereClause = " WHERE " + strings.Join(conds, " AND ")
	}

	var total int
	countSQL := `SELECT COUNT(*) FROM users` + whereClause
	if err := r.store.Read.QueryRowContext(ctx, countSQL, args...).Scan(&total); err != nil {
		return nil, 0, domain.ErrInternal(fmt.Errorf("count users: %w", err))
	}

	listArgs := append(append([]any(nil), args...), limit, offset)
	listSQL := `SELECT ` + userSelectCols + ` FROM users` + whereClause + ` ORDER BY created_at_ms DESC, id DESC LIMIT ? OFFSET ?`
	rows, err := r.store.Read.QueryContext(ctx, listSQL, listArgs...)
	if err != nil {
		return nil, 0, domain.ErrInternal(fmt.Errorf("list users: %w", err))
	}
	defer rows.Close()

	users := make([]*domain.User, 0)
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, 0, domain.ErrInternal(fmt.Errorf("scan user: %w", err))
		}
		users = append(users, u)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, domain.ErrInternal(fmt.Errorf("iterate users: %w", err))
	}
	return users, total, nil
}

// CountActiveSuperAdmins counts super_admin users whose status is active.
func (r *Repository) CountActiveSuperAdmins(ctx context.Context) (int, error) {
	var count int
	err := r.store.Read.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM users WHERE system_role = ? AND status = ?`,
		domain.RoleSuperAdmin,
		domain.UserStatusActive,
	).Scan(&count)
	if err != nil {
		return 0, domain.ErrInternal(fmt.Errorf("count active super admins: %w", err))
	}
	return count, nil
}

// SetUserKeyInitialized updates the key_initialized flag on a user.
func (r *Repository) SetUserKeyInitialized(ctx context.Context, userID string, initialized bool, nowMs int64) error {
	res, err := r.store.Write.ExecContext(
		ctx,
		`UPDATE users SET key_initialized = ?, updated_at_ms = ? WHERE id = ?`,
		boolToInt(initialized),
		nowMs,
		userID,
	)
	if err != nil {
		return domain.ErrInternal(fmt.Errorf("set user key_initialized: %w", err))
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return domain.ErrNotFound("用户不存在")
	}
	return nil
}

func (r *Repository) banUserInTx(ctx context.Context, tx *sql.Tx, targetUserID, adminID, reason string, untilMs *int64, nowMs int64) (*domain.User, error) {
	var reasonPtr *string
	if reason != "" {
		reasonPtr = &reason
	}
	var adminPtr *string
	if adminID != "" {
		adminPtr = &adminID
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE users
		SET status = ?, ban_reason = ?, banned_until_ms = ?, banned_by = ?, updated_at_ms = ?
		WHERE id = ?`,
		domain.UserStatusBanned,
		reasonPtr,
		untilMs,
		adminPtr,
		nowMs,
		targetUserID,
	)
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("ban user: %w", err))
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return nil, domain.ErrNotFound("用户不存在")
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, targetUserID); err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("revoke sessions on ban: %w", err))
	}

	return r.getUserByIDQ(ctx, tx, targetUserID)
}

func (r *Repository) unbanUserInTx(ctx context.Context, tx *sql.Tx, targetUserID string, nowMs int64) (*domain.User, error) {
	res, err := tx.ExecContext(ctx, `
		UPDATE users
		SET status = ?, ban_reason = NULL, banned_until_ms = NULL, banned_by = NULL, updated_at_ms = ?
		WHERE id = ?`,
		domain.UserStatusActive,
		nowMs,
		targetUserID,
	)
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("unban user: %w", err))
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return nil, domain.ErrNotFound("用户不存在")
	}

	return r.getUserByIDQ(ctx, tx, targetUserID)
}

// BanUserTx bans a user and deletes all their active sessions in a single transaction.
func (r *Repository) BanUserTx(ctx context.Context, targetUserID, adminID, reason string, untilMs *int64, nowMs int64) (*domain.User, error) {
	var updated *domain.User
	err := r.store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var txErr error
		updated, txErr = r.banUserInTx(ctx, tx, targetUserID, adminID, reason, untilMs, nowMs)
		return txErr
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// UnbanUserTx lifts a user ban in a write transaction.
func (r *Repository) UnbanUserTx(ctx context.Context, targetUserID string, nowMs int64) (*domain.User, error) {
	var updated *domain.User
	err := r.store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var txErr error
		updated, txErr = r.unbanUserInTx(ctx, tx, targetUserID, nowMs)
		return txErr
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// ClearExpiredBan lazily clears a temporary ban if banned_until_ms <= nowMs.
func (r *Repository) ClearExpiredBan(ctx context.Context, userID string, nowMs int64) (bool, error) {
	res, err := r.store.Write.ExecContext(ctx, `
		UPDATE users
		SET status = ?, ban_reason = NULL, banned_until_ms = NULL, banned_by = NULL, updated_at_ms = ?
		WHERE id = ? AND status = ? AND banned_until_ms IS NOT NULL AND banned_until_ms <= ?`,
		domain.UserStatusActive,
		nowMs,
		userID,
		domain.UserStatusBanned,
		nowMs,
	)
	if err != nil {
		return false, domain.ErrInternal(fmt.Errorf("clear expired ban: %w", err))
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ListAllBannedUsers returns all currently banned users (for warming in-memory cache on startup).
func (r *Repository) ListAllBannedUsers(ctx context.Context) ([]*domain.User, error) {
	rows, err := r.store.Read.QueryContext(
		ctx,
		`SELECT `+userSelectCols+` FROM users WHERE status = ?`,
		domain.UserStatusBanned,
	)
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("list banned users: %w", err))
	}
	defer rows.Close()

	out := make([]*domain.User, 0)
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, domain.ErrInternal(fmt.Errorf("scan banned user: %w", err))
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("iterate banned users: %w", err))
	}
	return out, nil
}

// CreateSession stores a hashed session token.
func (r *Repository) CreateSession(ctx context.Context, s *domain.Session) error {
	const q = `
		INSERT INTO sessions (token_hash, user_id, ip, user_agent, expires_at_ms, created_at_ms, last_active_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?)`
	_, err := r.store.Write.ExecContext(ctx, q,
		s.TokenHash,
		s.UserID,
		s.IP,
		s.UserAgent,
		s.ExpiresAtMs,
		s.CreatedAtMs,
		s.LastActiveMs,
	)
	if err != nil {
		if isForeignKeyConstraintErr(err) {
			return domain.ErrNotFound("用户不存在")
		}
		if isUniqueConstraintErr(err) {
			return domain.ErrConflict(domain.CodeConflict, "会话冲突")
		}
		return domain.ErrInternal(fmt.Errorf("create session: %w", err))
	}
	return nil
}

// GetSessionByHash fetches a session record by SHA-256 token hash.
func (r *Repository) GetSessionByHash(ctx context.Context, tokenHash []byte) (*domain.Session, error) {
	const q = `
		SELECT token_hash, user_id, ip, user_agent, expires_at_ms, created_at_ms, last_active_ms
		FROM sessions
		WHERE token_hash = ?`
	var s domain.Session
	err := r.store.Read.QueryRowContext(ctx, q, tokenHash).Scan(
		&s.TokenHash,
		&s.UserID,
		&s.IP,
		&s.UserAgent,
		&s.ExpiresAtMs,
		&s.CreatedAtMs,
		&s.LastActiveMs,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound("会话不存在")
	}
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("get session by hash: %w", err))
	}
	return &s, nil
}

// TouchSession updates a session's last_active_ms and sliding expires_at_ms.
func (r *Repository) TouchSession(ctx context.Context, tokenHash []byte, lastActiveMs, expiresAtMs int64) error {
	_, err := r.store.Write.ExecContext(
		ctx,
		`UPDATE sessions SET last_active_ms = ?, expires_at_ms = ? WHERE token_hash = ?`,
		lastActiveMs,
		expiresAtMs,
		tokenHash,
	)
	if err != nil {
		return domain.ErrInternal(fmt.Errorf("touch session: %w", err))
	}
	return nil
}

// DeleteSessionByHash deletes a single session by token hash (idempotent).
func (r *Repository) DeleteSessionByHash(ctx context.Context, tokenHash []byte) error {
	_, err := r.store.Write.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, tokenHash)
	if err != nil {
		return domain.ErrInternal(fmt.Errorf("delete session by hash: %w", err))
	}
	return nil
}

// DeleteSessionsByUserID deletes all sessions belonging to a user.
func (r *Repository) DeleteSessionsByUserID(ctx context.Context, userID string) error {
	_, err := r.store.Write.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID)
	if err != nil {
		return domain.ErrInternal(fmt.Errorf("delete sessions by user: %w", err))
	}
	return nil
}

// DeleteExpiredSessions removes all expired sessions and returns the number removed.
func (r *Repository) DeleteExpiredSessions(ctx context.Context, nowMs int64) (int64, error) {
	res, err := r.store.Write.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at_ms <= ?`, nowMs)
	if err != nil {
		return 0, domain.ErrInternal(fmt.Errorf("delete expired sessions: %w", err))
	}
	n, _ := res.RowsAffected()
	return n, nil
}
