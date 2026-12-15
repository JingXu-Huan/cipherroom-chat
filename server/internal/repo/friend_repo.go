package repo

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"chat-server/internal/domain"
)

const friendReqJoinSelect = `
	SELECT fr.id,
	       fr.from_user_id, uf.username, uf.display_name,
	       fr.to_user_id, ut.username, ut.display_name,
	       fr.note, fr.status, fr.created_at_ms, fr.updated_at_ms
	FROM friend_requests fr
	JOIN users uf ON uf.id = fr.from_user_id
	JOIN users ut ON ut.id = fr.to_user_id`

func scanFriendRequest(row interface{ Scan(dest ...any) error }) (*domain.FriendRequest, error) {
	var fr domain.FriendRequest
	err := row.Scan(
		&fr.ID,
		&fr.FromUserID,
		&fr.FromUsername,
		&fr.FromDisplayName,
		&fr.ToUserID,
		&fr.ToUsername,
		&fr.ToDisplayName,
		&fr.Note,
		&fr.Status,
		&fr.CreatedAtMs,
		&fr.UpdatedAtMs,
	)
	if err != nil {
		return nil, err
	}
	return &fr, nil
}

func (r *Repository) getFriendRequestByIDQ(ctx context.Context, q queryer, id string) (*domain.FriendRequest, error) {
	row := q.QueryRowContext(ctx, friendReqJoinSelect+` WHERE fr.id = ?`, id)
	fr, err := scanFriendRequest(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound("好友申请不存在")
	}
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("query friend request: %w", err))
	}
	return fr, nil
}

// AreFriends reports whether userA and userB currently have an active friendship.
func (r *Repository) AreFriends(ctx context.Context, userA, userB string) (bool, error) {
	if userA == "" || userB == "" || userA == userB {
		return false, nil
	}
	low, high := domain.CanonicalPair(userA, userB)
	var exists int
	err := r.store.Read.QueryRowContext(
		ctx,
		`SELECT EXISTS(SELECT 1 FROM friendships WHERE user_low_id = ? AND user_high_id = ?)`,
		low, high,
	).Scan(&exists)
	if err != nil {
		return false, domain.ErrInternal(fmt.Errorf("check friendship: %w", err))
	}
	return exists == 1, nil
}

// CreateFriendRequest inserts a new pending friend request and returns the hydrated record.
func (r *Repository) CreateFriendRequest(ctx context.Context, req *domain.FriendRequest) (*domain.FriendRequest, error) {
	if req.FromUserID == "" || req.ToUserID == "" || req.FromUserID == req.ToUserID {
		return nil, domain.ErrInvalidArgument("无效的好友申请对象")
	}
	if req.ID == "" {
		id, err := newUUIDv7()
		if err != nil {
			return nil, err
		}
		req.ID = id
	}
	if req.Status == "" {
		req.Status = domain.FriendReqPending
	}

	var created *domain.FriendRequest
	err := r.store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		const q = `
			INSERT INTO friend_requests (id, from_user_id, to_user_id, note, status, created_at_ms, updated_at_ms)
			VALUES (?, ?, ?, ?, ?, ?, ?)`
		if _, err := tx.ExecContext(ctx, q,
			req.ID,
			req.FromUserID,
			req.ToUserID,
			req.Note,
			req.Status,
			req.CreatedAtMs,
			req.UpdatedAtMs,
		); err != nil {
			if isUniqueConstraintErr(err) {
				return domain.ErrConflict(domain.CodeConflict, "已存在待处理的好友申请")
			}
			if isForeignKeyConstraintErr(err) {
				return domain.ErrNotFound("目标用户不存在")
			}
			return domain.ErrInternal(fmt.Errorf("create friend request: %w", err))
		}
		var txErr error
		created, txErr = r.getFriendRequestByIDQ(ctx, tx, req.ID)
		return txErr
	})
	if err != nil {
		return nil, err
	}
	return created, nil
}

// GetFriendRequestByID fetches a friend request with sender/recipient metadata.
func (r *Repository) GetFriendRequestByID(ctx context.Context, id string) (*domain.FriendRequest, error) {
	return r.getFriendRequestByIDQ(ctx, r.store.Read, id)
}

// GetPendingFriendRequestBetween returns the pending friend request from fromID to toID, if any.
func (r *Repository) GetPendingFriendRequestBetween(ctx context.Context, fromID, toID string) (*domain.FriendRequest, error) {
	row := r.store.Read.QueryRowContext(
		ctx,
		friendReqJoinSelect+` WHERE fr.from_user_id = ? AND fr.to_user_id = ? AND fr.status = ?`,
		fromID, toID, domain.FriendReqPending,
	)
	fr, err := scanFriendRequest(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound("好友申请不存在")
	}
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("get pending friend request: %w", err))
	}
	return fr, nil
}

// ListFriendRequestsForUser returns all incoming and outgoing friend requests for a user.
func (r *Repository) ListFriendRequestsForUser(ctx context.Context, userID string) (incoming []domain.FriendRequest, outgoing []domain.FriendRequest, err error) {
	incoming = make([]domain.FriendRequest, 0)
	outgoing = make([]domain.FriendRequest, 0)

	inRows, err := r.store.Read.QueryContext(
		ctx,
		friendReqJoinSelect+` WHERE fr.to_user_id = ? ORDER BY fr.created_at_ms DESC, fr.id DESC`,
		userID,
	)
	if err != nil {
		return nil, nil, domain.ErrInternal(fmt.Errorf("list incoming friend requests: %w", err))
	}
	defer inRows.Close()
	for inRows.Next() {
		fr, scanErr := scanFriendRequest(inRows)
		if scanErr != nil {
			return nil, nil, domain.ErrInternal(fmt.Errorf("scan incoming friend request: %w", scanErr))
		}
		incoming = append(incoming, *fr)
	}
	if err := inRows.Err(); err != nil {
		return nil, nil, domain.ErrInternal(fmt.Errorf("iterate incoming friend requests: %w", err))
	}

	outRows, err := r.store.Read.QueryContext(
		ctx,
		friendReqJoinSelect+` WHERE fr.from_user_id = ? ORDER BY fr.created_at_ms DESC, fr.id DESC`,
		userID,
	)
	if err != nil {
		return nil, nil, domain.ErrInternal(fmt.Errorf("list outgoing friend requests: %w", err))
	}
	defer outRows.Close()
	for outRows.Next() {
		fr, scanErr := scanFriendRequest(outRows)
		if scanErr != nil {
			return nil, nil, domain.ErrInternal(fmt.Errorf("scan outgoing friend request: %w", scanErr))
		}
		outgoing = append(outgoing, *fr)
	}
	if err := outRows.Err(); err != nil {
		return nil, nil, domain.ErrInternal(fmt.Errorf("iterate outgoing friend requests: %w", err))
	}

	return incoming, outgoing, nil
}

// RespondFriendRequestAcceptTx atomically accepts a pending friend request, inserts the canonical
// friendship pair, and idempotently finds or creates the direct conversation and both member rows.
func (r *Repository) RespondFriendRequestAcceptTx(ctx context.Context, reqID, actorID string, nowMs int64) (*domain.FriendRequest, string, error) {
	var (
		updatedReq *domain.FriendRequest
		convID     string
	)
	err := r.store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		req, err := r.getFriendRequestByIDQ(ctx, tx, reqID)
		if err != nil {
			return err
		}
		if req.ToUserID != actorID {
			return domain.ErrForbidden("无权同意该好友申请")
		}
		if req.Status != domain.FriendReqPending {
			return domain.ErrConflict(domain.CodeConflict, "该好友申请已被处理")
		}

		res, err := tx.ExecContext(
			ctx,
			`UPDATE friend_requests SET status = ?, updated_at_ms = ? WHERE id = ? AND status = ?`,
			domain.FriendReqAccepted, nowMs, reqID, domain.FriendReqPending,
		)
		if err != nil {
			return domain.ErrInternal(fmt.Errorf("accept friend request: %w", err))
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return domain.ErrConflict(domain.CodeConflict, "该好友申请已被处理")
		}

		// If a reverse pending request exists between the same pair, mark it accepted as well.
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE friend_requests SET status = ?, updated_at_ms = ? WHERE from_user_id = ? AND to_user_id = ? AND status = ?`,
			domain.FriendReqAccepted, nowMs, req.ToUserID, req.FromUserID, domain.FriendReqPending,
		); err != nil {
			return domain.ErrInternal(fmt.Errorf("merge reverse friend request: %w", err))
		}

		low, high := domain.CanonicalPair(req.FromUserID, req.ToUserID)
		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO friendships (user_low_id, user_high_id, created_at_ms) VALUES (?, ?, ?) ON CONFLICT(user_low_id, user_high_id) DO NOTHING`,
			low, high, nowMs,
		); err != nil {
			return domain.ErrInternal(fmt.Errorf("insert friendship: %w", err))
		}

		directKey := domain.DirectKey(low, high)
		err = tx.QueryRowContext(ctx, `SELECT id FROM conversations WHERE direct_key = ?`, directKey).Scan(&convID)
		if errors.Is(err, sql.ErrNoRows) {
			convID, err = newUUIDv7()
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO conversations (id, type, direct_key, last_seq, created_at_ms, updated_at_ms)
				VALUES (?, ?, ?, 0, ?, ?)`,
				convID, domain.ConversationTypeDirect, directKey, nowMs, nowMs,
			); err != nil {
				return domain.ErrInternal(fmt.Errorf("create direct conversation: %w", err))
			}
		} else if err != nil {
			return domain.ErrInternal(fmt.Errorf("lookup direct conversation: %w", err))
		}

		for _, uid := range []string{low, high} {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO conversation_members (conversation_id, user_id, role, last_read_seq, joined_at_ms)
				VALUES (?, ?, ?, 0, ?)
				ON CONFLICT(conversation_id, user_id) DO NOTHING`,
				convID, uid, domain.MemberRoleMember, nowMs,
			); err != nil {
				return domain.ErrInternal(fmt.Errorf("insert direct conversation member: %w", err))
			}
		}

		updatedReq, err = r.getFriendRequestByIDQ(ctx, tx, reqID)
		return err
	})
	if err != nil {
		return nil, "", err
	}
	return updatedReq, convID, nil
}

// UpdateFriendRequestStatus updates a pending friend request to rejected or canceled.
func (r *Repository) UpdateFriendRequestStatus(ctx context.Context, reqID, status string, nowMs int64) (*domain.FriendRequest, error) {
	if status != domain.FriendReqRejected && status != domain.FriendReqCanceled && status != domain.FriendReqAccepted {
		return nil, domain.ErrInvalidArgument("无效的好友申请状态")
	}
	var updated *domain.FriendRequest
	err := r.store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		existing, err := r.getFriendRequestByIDQ(ctx, tx, reqID)
		if err != nil {
			return err
		}
		if existing.Status != domain.FriendReqPending {
			return domain.ErrConflict(domain.CodeConflict, "该好友申请已被处理")
		}
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE friend_requests SET status = ?, updated_at_ms = ? WHERE id = ? AND status = ?`,
			status, nowMs, reqID, domain.FriendReqPending,
		); err != nil {
			return domain.ErrInternal(fmt.Errorf("update friend request status: %w", err))
		}
		updated, err = r.getFriendRequestByIDQ(ctx, tx, reqID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// ListFriends returns all current friends of userID along with each pair's direct conversation ID.
func (r *Repository) ListFriends(ctx context.Context, userID string) ([]domain.FriendDTO, error) {
	const q = `
		SELECT u.id, u.username, u.display_name, COALESCE(fr.remark, ''), u.status, COALESCE(c.id, ''), f.created_at_ms
		FROM (
			SELECT user_low_id, user_high_id, user_high_id AS friend_id, created_at_ms
			FROM friendships
			WHERE user_low_id = ?
			UNION ALL
			SELECT user_low_id, user_high_id, user_low_id AS friend_id, created_at_ms
			FROM friendships
			WHERE user_high_id = ?
		) f
		JOIN users u ON u.id = f.friend_id
		LEFT JOIN friend_remarks fr ON fr.user_id = ? AND fr.friend_id = u.id
		LEFT JOIN conversations c ON c.direct_key = ('dm:' || f.user_low_id || ':' || f.user_high_id)
		ORDER BY f.created_at_ms DESC, u.id ASC`

	rows, err := r.store.Read.QueryContext(ctx, q, userID, userID, userID)
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("list friends: %w", err))
	}
	defer rows.Close()

	friends := make([]domain.FriendDTO, 0)
	for rows.Next() {
		var f domain.FriendDTO
		if err := rows.Scan(
			&f.UserID,
			&f.Username,
			&f.DisplayName,
			&f.Remark,
			&f.Status,
			&f.ConversationID,
			&f.CreatedAtMs,
		); err != nil {
			return nil, domain.ErrInternal(fmt.Errorf("scan friend: %w", err))
		}
		friends = append(friends, f)
	}
	if err := rows.Err(); err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("iterate friends: %w", err))
	}
	return friends, nil
}

// SetFriendRemark creates, updates, or clears userID's private remark for friendID.
func (r *Repository) SetFriendRemark(ctx context.Context, userID, friendID, remark string, nowMs int64) error {
	low, high := domain.CanonicalPair(userID, friendID)
	return r.store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var exists int
		if err := tx.QueryRowContext(
			ctx,
			`SELECT EXISTS(SELECT 1 FROM friendships WHERE user_low_id = ? AND user_high_id = ?)`,
			low, high,
		).Scan(&exists); err != nil {
			return domain.ErrInternal(fmt.Errorf("check friendship for remark: %w", err))
		}
		if exists == 0 {
			return domain.NewAppError(403, domain.CodeNotFriends, "双方不是好友关系，无法设置备注")
		}
		if remark == "" {
			if _, err := tx.ExecContext(
				ctx,
				`DELETE FROM friend_remarks WHERE user_id = ? AND friend_id = ?`,
				userID, friendID,
			); err != nil {
				return domain.ErrInternal(fmt.Errorf("delete friend remark: %w", err))
			}
			return nil
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO friend_remarks (user_id, friend_id, remark, updated_at_ms)
			VALUES (?, ?, ?, ?)
			ON CONFLICT(user_id, friend_id) DO UPDATE SET
				remark = excluded.remark,
				updated_at_ms = excluded.updated_at_ms`,
			userID, friendID, remark, nowMs,
		); err != nil {
			return domain.ErrInternal(fmt.Errorf("upsert friend remark: %w", err))
		}
		return nil
	})
}

// DeleteFriendship removes the friendship between userA and userB and returns their direct conversation ID if it exists.
func (r *Repository) DeleteFriendship(ctx context.Context, userA, userB string) (string, error) {
	low, high := domain.CanonicalPair(userA, userB)
	var convID string

	err := r.store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(
			ctx,
			`DELETE FROM friendships WHERE user_low_id = ? AND user_high_id = ?`,
			low, high,
		)
		if err != nil {
			return domain.ErrInternal(fmt.Errorf("delete friendship: %w", err))
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return domain.ErrNotFound("好友关系不存在")
		}

		directKey := domain.DirectKey(low, high)
		err = tx.QueryRowContext(ctx, `SELECT id FROM conversations WHERE direct_key = ?`, directKey).Scan(&convID)
		if errors.Is(err, sql.ErrNoRows) {
			convID = ""
			return nil
		}
		if err != nil {
			return domain.ErrInternal(fmt.Errorf("lookup direct conversation on delete friendship: %w", err))
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return convID, nil
}
