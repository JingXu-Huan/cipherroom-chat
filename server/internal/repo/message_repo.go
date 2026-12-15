package repo

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"

	"chat-server/internal/domain"
)

const messageSelectCols = `
	id, conversation_id, seq, client_msg_id, sender_id, msg_type,
	key_epoch, key_meta_json, ciphertext, nonce, msg_salt, status,
	created_at_ms, recalled_at_ms`

func scanMessage(row interface{ Scan(dest ...any) error }) (*domain.Message, error) {
	var (
		m            domain.Message
		keyMetaJSON  sql.NullString
		recalledAtMs sql.NullInt64
	)
	err := row.Scan(
		&m.ID,
		&m.ConversationID,
		&m.Seq,
		&m.ClientMsgID,
		&m.SenderID,
		&m.MsgType,
		&m.KeyEpoch,
		&keyMetaJSON,
		&m.Ciphertext,
		&m.Nonce,
		&m.MsgSalt,
		&m.Status,
		&m.CreatedAtMs,
		&recalledAtMs,
	)
	if err != nil {
		return nil, err
	}
	m.KeyMetaJSON = nullableString(keyMetaJSON)
	m.RecalledAtMs = nullableInt64(recalledAtMs)
	return &m, nil
}

// GetConversationByID fetches a conversation record by ID.
func (r *Repository) GetConversationByID(ctx context.Context, convID string) (*domain.Conversation, error) {
	const q = `
		SELECT id, type, direct_key, last_seq, created_at_ms, updated_at_ms
		FROM conversations
		WHERE id = ?`

	var (
		c         domain.Conversation
		directKey sql.NullString
	)
	err := r.store.Read.QueryRowContext(ctx, q, convID).Scan(
		&c.ID,
		&c.Type,
		&directKey,
		&c.LastSeq,
		&c.CreatedAtMs,
		&c.UpdatedAtMs,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound("会话不存在")
	}
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("get conversation by id: %w", err))
	}
	c.DirectKey = nullableString(directKey)
	return &c, nil
}

// ListConversationSummariesForUser returns all conversations for userID with peer/group metadata,
// member read watermarks, last message, and unread count.
func (r *Repository) ListConversationSummariesForUser(ctx context.Context, userID string) ([]domain.ConversationSummaryDTO, error) {
	const baseSQL = `
		SELECT c.id, c.type, c.last_seq, c.updated_at_ms,
		       my_cm.role, my_cm.last_read_seq,
		       g.name, g.status, g.ban_reason, g.current_key_epoch, g.needs_key_rotation
		FROM conversations c
		JOIN conversation_members my_cm
		  ON my_cm.conversation_id = c.id AND my_cm.user_id = ?
		LEFT JOIN groups g
		  ON g.conversation_id = c.id
		ORDER BY c.updated_at_ms DESC, c.id DESC`

	rows, err := r.store.Read.QueryContext(ctx, baseSQL, userID)
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("list conversations for user: %w", err))
	}
	defer rows.Close()

	summaries := make([]domain.ConversationSummaryDTO, 0)
	indexByID := make(map[string]int)
	convIDs := make([]string, 0)

	for rows.Next() {
		var (
			id              string
			convType        string
			lastSeq         int64
			updatedAtMs     int64
			myRole          string
			myLastReadSeq   int64
			gName           sql.NullString
			gStatus         sql.NullString
			gBanReason      sql.NullString
			gEpoch          sql.NullInt64
			gNeedsRotation  sql.NullInt64
		)
		if err := rows.Scan(
			&id, &convType, &lastSeq, &updatedAtMs,
			&myRole, &myLastReadSeq,
			&gName, &gStatus, &gBanReason, &gEpoch, &gNeedsRotation,
		); err != nil {
			return nil, domain.ErrInternal(fmt.Errorf("scan conversation summary: %w", err))
		}

		unread := lastSeq - myLastReadSeq
		if unread < 0 {
			unread = 0
		}

		dto := domain.ConversationSummaryDTO{
			ID:               id,
			Type:             convType,
			LastSeq:          lastSeq,
			MyLastReadSeq:    myLastReadSeq,
			UnreadCount:      unread,
			UpdatedAtMs:      updatedAtMs,
			MembersReadState: make([]domain.MemberReadStateDTO, 0),
		}
		if convType == domain.ConversationTypeGroup && gName.Valid {
			dto.Group = &domain.ConversationGroupMetaDTO{
				Name:             gName.String,
				Status:           gStatus.String,
				BanReason:        nullableString(gBanReason),
				CurrentKeyEpoch:  int(gEpoch.Int64),
				NeedsKeyRotation: intToBool(int(gNeedsRotation.Int64)),
				MyRole:           myRole,
			}
		}

		indexByID[id] = len(summaries)
		summaries = append(summaries, dto)
		convIDs = append(convIDs, id)
	}
	if err := rows.Err(); err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("iterate conversation summaries: %w", err))
	}

	if len(convIDs) == 0 {
		return summaries, nil
	}

	// Build friend set for O(1) is_friend checks on direct conversations.
	friendSet := make(map[string]bool)
	fRows, err := r.store.Read.QueryContext(ctx, `
		SELECT user_high_id FROM friendships WHERE user_low_id = ?
		UNION ALL
		SELECT user_low_id FROM friendships WHERE user_high_id = ?`,
		userID, userID,
	)
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("list friend ids for summaries: %w", err))
	}
	for fRows.Next() {
		var fid string
		if err := fRows.Scan(&fid); err != nil {
			_ = fRows.Close()
			return nil, domain.ErrInternal(fmt.Errorf("scan friend id for summaries: %w", err))
		}
		friendSet[fid] = true
	}
	if err := fRows.Err(); err != nil {
		_ = fRows.Close()
		return nil, domain.ErrInternal(fmt.Errorf("iterate friend ids for summaries: %w", err))
	}
	_ = fRows.Close()

	// Load per-user friend remarks for direct conversation peer display.
	remarkMap := make(map[string]string)
	rRows, err := r.store.Read.QueryContext(ctx, `
		SELECT friend_id, remark FROM friend_remarks WHERE user_id = ?`,
		userID,
	)
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("list friend remarks for summaries: %w", err))
	}
	for rRows.Next() {
		var fid, remark string
		if err := rRows.Scan(&fid, &remark); err != nil {
			_ = rRows.Close()
			return nil, domain.ErrInternal(fmt.Errorf("scan friend remark for summaries: %w", err))
		}
		remarkMap[fid] = remark
	}
	if err := rRows.Err(); err != nil {
		_ = rRows.Close()
		return nil, domain.ErrInternal(fmt.Errorf("iterate friend remarks for summaries: %w", err))
	}
	_ = rRows.Close()

	// Batch load all conversation members + basic user info.
	convArgs := make([]any, len(convIDs))
	for i, id := range convIDs {
		convArgs[i] = id
	}
	inClause := placeholders(len(convIDs))

	mRows, err := r.store.Read.QueryContext(ctx, `
		SELECT cm.conversation_id, cm.user_id, cm.last_read_seq, cm.last_read_at_ms,
		       u.username, u.display_name, u.status
		FROM conversation_members cm
		JOIN users u ON u.id = cm.user_id
		WHERE cm.conversation_id IN (`+inClause+`)
		ORDER BY cm.conversation_id ASC, cm.joined_at_ms ASC, cm.user_id ASC`,
		convArgs...,
	)
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("batch load conversation members: %w", err))
	}
	for mRows.Next() {
		var (
			convID       string
			uid          string
			lastReadSeq  int64
			lastReadAtMs sql.NullInt64
			username     string
			displayName  string
			status       string
		)
		if err := mRows.Scan(&convID, &uid, &lastReadSeq, &lastReadAtMs, &username, &displayName, &status); err != nil {
			_ = mRows.Close()
			return nil, domain.ErrInternal(fmt.Errorf("scan summary member: %w", err))
		}
		idx, ok := indexByID[convID]
		if !ok {
			continue
		}
		summaries[idx].MembersReadState = append(summaries[idx].MembersReadState, domain.MemberReadStateDTO{
			UserID:       uid,
			LastReadSeq:  lastReadSeq,
			LastReadAtMs: nullableInt64(lastReadAtMs),
		})
		if summaries[idx].Type == domain.ConversationTypeGroup && summaries[idx].Group != nil {
			summaries[idx].Group.MemberCount++
		} else if summaries[idx].Type == domain.ConversationTypeDirect && uid != userID {
			summaries[idx].Peer = &domain.ConversationPeerDTO{
				UserID:      uid,
				Username:    username,
				DisplayName: displayName,
				Remark:      remarkMap[uid],
				Status:      status,
				IsFriend:    friendSet[uid],
			}
		}
	}
	if err := mRows.Err(); err != nil {
		_ = mRows.Close()
		return nil, domain.ErrInternal(fmt.Errorf("iterate summary members: %w", err))
	}
	_ = mRows.Close()

	// Batch load latest message per conversation.
	msgRows, err := r.store.Read.QueryContext(ctx, `
		SELECT m.id, m.conversation_id, m.seq, m.client_msg_id, m.sender_id, m.msg_type,
		       m.key_epoch, m.key_meta_json, m.ciphertext, m.nonce, m.msg_salt, m.status,
		       m.created_at_ms, m.recalled_at_ms
		FROM messages m
		JOIN (
			SELECT conversation_id, MAX(seq) AS max_seq
			FROM messages
			WHERE conversation_id IN (`+inClause+`)
			GROUP BY conversation_id
		) latest
		  ON m.conversation_id = latest.conversation_id AND m.seq = latest.max_seq`,
		convArgs...,
	)
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("batch load last messages: %w", err))
	}
	defer msgRows.Close()

	for msgRows.Next() {
		m, scanErr := scanMessage(msgRows)
		if scanErr != nil {
			return nil, domain.ErrInternal(fmt.Errorf("scan last message: %w", scanErr))
		}
		if idx, ok := indexByID[m.ConversationID]; ok {
			dto := m.ToDTO()
			summaries[idx].LastMessage = &dto
		}
	}
	if err := msgRows.Err(); err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("iterate last messages: %w", err))
	}

	return summaries, nil
}

// InsertMessageTx atomically inserts a new encrypted message with strict idempotency on
// (conversation_id, sender_id, client_msg_id). If already inserted, returns the existing message
// with deduplicated=true without incrementing conversations.last_seq.
func (r *Repository) InsertMessageTx(ctx context.Context, msg *domain.Message) (*domain.Message, bool, error) {
	if msg.ConversationID == "" || msg.SenderID == "" || msg.ClientMsgID == "" {
		return nil, false, domain.ErrInvalidArgument("消息缺少必要标识字段")
	}
	if msg.MsgType == "" {
		msg.MsgType = domain.MsgTypeText
	}
	if msg.MsgType != domain.MsgTypeText {
		return nil, false, domain.NewAppError(http.StatusBadRequest, domain.CodeUnsupportedMsgType, "不支持的消息类型")
	}
	if msg.Status == "" {
		msg.Status = domain.MsgStatusNormal
	}

	var (
		stored       *domain.Message
		deduplicated bool
	)

	err := r.store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		// 1. Idempotency check BEFORE incrementing seq.
		existingRow := tx.QueryRowContext(
			ctx,
			`SELECT `+messageSelectCols+` FROM messages WHERE conversation_id = ? AND sender_id = ? AND client_msg_id = ?`,
			msg.ConversationID, msg.SenderID, msg.ClientMsgID,
		)
		existing, err := scanMessage(existingRow)
		if err == nil {
			stored = existing
			deduplicated = true
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return domain.ErrInternal(fmt.Errorf("check idempotent message: %w", err))
		}

		// 2. Atomically increment conversation last_seq and touch updated_at_ms.
		var newSeq int64
		err = tx.QueryRowContext(
			ctx,
			`UPDATE conversations SET last_seq = last_seq + 1, updated_at_ms = ? WHERE id = ? RETURNING last_seq`,
			msg.CreatedAtMs, msg.ConversationID,
		).Scan(&newSeq)
		if errors.Is(err, sql.ErrNoRows) {
			return domain.ErrNotFound("会话不存在")
		}
		if err != nil {
			return domain.ErrInternal(fmt.Errorf("increment conversation last_seq: %w", err))
		}

		msgID := msg.ID
		if msgID == "" {
			var idErr error
			msgID, idErr = newUUIDv7()
			if idErr != nil {
				return idErr
			}
		}

		// 3. Insert message row.
		const insertSQL = `
			INSERT INTO messages (
				id, conversation_id, seq, client_msg_id, sender_id, msg_type,
				key_epoch, key_meta_json, ciphertext, nonce, msg_salt, status,
				created_at_ms, recalled_at_ms
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

		if _, err := tx.ExecContext(ctx, insertSQL,
			msgID,
			msg.ConversationID,
			newSeq,
			msg.ClientMsgID,
			msg.SenderID,
			msg.MsgType,
			msg.KeyEpoch,
			msg.KeyMetaJSON,
			msg.Ciphertext,
			msg.Nonce,
			msg.MsgSalt,
			msg.Status,
			msg.CreatedAtMs,
			msg.RecalledAtMs,
		); err != nil {
			if isForeignKeyConstraintErr(err) {
				return domain.ErrNotFound("会话或发送者不存在")
			}
			return domain.ErrInternal(fmt.Errorf("insert message: %w", err))
		}

		// 4. Advance sender's own read watermark monotonically.
		if _, err := tx.ExecContext(ctx, `
			UPDATE conversation_members
			SET last_read_seq = MAX(last_read_seq, ?),
			    last_read_at_ms = CASE WHEN ? > last_read_seq THEN ? ELSE last_read_at_ms END
			WHERE conversation_id = ? AND user_id = ?`,
			newSeq, newSeq, msg.CreatedAtMs, msg.ConversationID, msg.SenderID,
		); err != nil {
			return domain.ErrInternal(fmt.Errorf("advance sender read watermark: %w", err))
		}

		cp := *msg
		cp.ID = msgID
		cp.Seq = newSeq
		stored = &cp
		deduplicated = false
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return stored, deduplicated, nil
}

// GetMessageByID fetches a single message by ID (scoped to convID when non-empty).
func (r *Repository) GetMessageByID(ctx context.Context, convID, msgID string) (*domain.Message, error) {
	var row *sql.Row
	if convID != "" {
		row = r.store.Read.QueryRowContext(
			ctx,
			`SELECT `+messageSelectCols+` FROM messages WHERE id = ? AND conversation_id = ?`,
			msgID, convID,
		)
	} else {
		row = r.store.Read.QueryRowContext(
			ctx,
			`SELECT `+messageSelectCols+` FROM messages WHERE id = ?`,
			msgID,
		)
	}
	m, err := scanMessage(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound("消息不存在")
	}
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("get message by id: %w", err))
	}
	return m, nil
}

// ListMessages paginates encrypted messages in a conversation and always returns them ordered by seq ASC.
func (r *Repository) ListMessages(ctx context.Context, convID string, beforeSeq, afterSeq int64, limit int) ([]*domain.Message, bool, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	fetchLimit := limit + 1

	var (
		rows    *sql.Rows
		err     error
		reverse bool
	)

	switch {
	case afterSeq > 0 && beforeSeq > 0:
		rows, err = r.store.Read.QueryContext(
			ctx,
			`SELECT `+messageSelectCols+` FROM messages WHERE conversation_id = ? AND seq > ? AND seq < ? ORDER BY seq ASC LIMIT ?`,
			convID, afterSeq, beforeSeq, fetchLimit,
		)
	case afterSeq > 0:
		rows, err = r.store.Read.QueryContext(
			ctx,
			`SELECT `+messageSelectCols+` FROM messages WHERE conversation_id = ? AND seq > ? ORDER BY seq ASC LIMIT ?`,
			convID, afterSeq, fetchLimit,
		)
	case beforeSeq > 0:
		reverse = true
		rows, err = r.store.Read.QueryContext(
			ctx,
			`SELECT `+messageSelectCols+` FROM messages WHERE conversation_id = ? AND seq < ? ORDER BY seq DESC LIMIT ?`,
			convID, beforeSeq, fetchLimit,
		)
	default:
		reverse = true
		rows, err = r.store.Read.QueryContext(
			ctx,
			`SELECT `+messageSelectCols+` FROM messages WHERE conversation_id = ? ORDER BY seq DESC LIMIT ?`,
			convID, fetchLimit,
		)
	}
	if err != nil {
		return nil, false, domain.ErrInternal(fmt.Errorf("list messages: %w", err))
	}
	defer rows.Close()

	msgs := make([]*domain.Message, 0, limit)
	for rows.Next() {
		m, scanErr := scanMessage(rows)
		if scanErr != nil {
			return nil, false, domain.ErrInternal(fmt.Errorf("scan message: %w", scanErr))
		}
		msgs = append(msgs, m)
	}
	if err := rows.Err(); err != nil {
		return nil, false, domain.ErrInternal(fmt.Errorf("iterate messages: %w", err))
	}

	hasMore := false
	if len(msgs) > limit {
		hasMore = true
		msgs = msgs[:limit]
	}

	if reverse {
		for i, j := 0, len(msgs)-1; i < j; i, j = i+1, j-1 {
			msgs[i], msgs[j] = msgs[j], msgs[i]
		}
	}

	return msgs, hasMore, nil
}

// RecallMessageTx atomically verifies message ownership and server-authoritative recall window
// (nowMs - created_at_ms <= recallWindowMs), physically erases ciphertext/nonce/msg_salt/key_meta_json,
// sets status='recalled', and appends a message.recalled event.
// Recalling an already-recalled message owned by actorID returns idempotently with alreadyRecalled=true.
func (r *Repository) RecallMessageTx(ctx context.Context, convID, msgID, actorID string, nowMs, recallWindowMs int64) (*domain.Message, int64, bool, error) {
	if recallWindowMs <= 0 {
		recallWindowMs = domain.RecallWindowMs
	}

	var (
		updated         *domain.Message
		eventID         int64
		alreadyRecalled bool
	)

	err := r.store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		row := tx.QueryRowContext(
			ctx,
			`SELECT `+messageSelectCols+` FROM messages WHERE id = ? AND conversation_id = ?`,
			msgID, convID,
		)
		msg, err := scanMessage(row)
		if errors.Is(err, sql.ErrNoRows) {
			return domain.ErrNotFound("消息不存在")
		}
		if err != nil {
			return domain.ErrInternal(fmt.Errorf("load message for recall: %w", err))
		}

		if msg.SenderID != actorID {
			return domain.ErrForbidden("只能撤回自己发送的消息")
		}

		if msg.Status == domain.MsgStatusRecalled {
			updated = msg
			alreadyRecalled = true
			return nil
		}

		if nowMs-msg.CreatedAtMs > recallWindowMs {
			return domain.NewAppError(
				http.StatusUnprocessableEntity,
				domain.CodeRecallWindowExpired,
				"超过 2 分钟撤回时限，无法撤回消息",
			)
		}

		if _, err := tx.ExecContext(ctx, `
			UPDATE messages
			SET status = ?,
			    ciphertext = NULL,
			    nonce = NULL,
			    msg_salt = NULL,
			    key_meta_json = NULL,
			    recalled_at_ms = ?
			WHERE id = ? AND conversation_id = ?`,
			domain.MsgStatusRecalled, nowMs, msgID, convID,
		); err != nil {
			return domain.ErrInternal(fmt.Errorf("erase recalled message: %w", err))
		}

		if _, err := tx.ExecContext(ctx, `UPDATE conversations SET updated_at_ms = ? WHERE id = ?`, nowMs, convID); err != nil {
			return domain.ErrInternal(fmt.Errorf("touch conversation on recall: %w", err))
		}

		eventID, err = r.AppendConversationEventTx(ctx, tx, convID, "message.recalled", map[string]any{
			"conversation_id": convID,
			"message_id":      msgID,
			"seq":             msg.Seq,
			"recalled_by":     actorID,
			"recalled_at_ms":  nowMs,
		}, nowMs)
		if err != nil {
			return err
		}

		msg.Status = domain.MsgStatusRecalled
		msg.Ciphertext = nil
		msg.Nonce = nil
		msg.MsgSalt = nil
		msg.KeyMetaJSON = nil
		recalledAt := nowMs
		msg.RecalledAtMs = &recalledAt
		updated = msg
		alreadyRecalled = false
		return nil
	})
	if err != nil {
		return nil, 0, false, err
	}
	return updated, eventID, alreadyRecalled, nil
}

// UpdateReadCursorTx monotonically advances a member's last_read_seq within [0, conversations.last_seq].
// Emits a read.receipt event only when last_read_seq strictly advances.
func (r *Repository) UpdateReadCursorTx(ctx context.Context, convID, userID string, reqLastReadSeq, nowMs int64) (bool, int64, int64, error) {
	if reqLastReadSeq < 0 {
		return false, 0, 0, domain.ErrInvalidArgument("已读序号不能为负数")
	}

	var (
		updated bool
		newSeq  int64
		eventID int64
	)

	err := r.store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var convLastSeq int64
		err := tx.QueryRowContext(ctx, `SELECT last_seq FROM conversations WHERE id = ?`, convID).Scan(&convLastSeq)
		if errors.Is(err, sql.ErrNoRows) {
			return domain.ErrNotFound("会话不存在")
		}
		if err != nil {
			return domain.ErrInternal(fmt.Errorf("load conversation last_seq: %w", err))
		}

		var currentReadSeq int64
		err = tx.QueryRowContext(
			ctx,
			`SELECT last_read_seq FROM conversation_members WHERE conversation_id = ? AND user_id = ?`,
			convID, userID,
		).Scan(&currentReadSeq)
		if errors.Is(err, sql.ErrNoRows) {
			return domain.ErrForbidden("非会话成员")
		}
		if err != nil {
			return domain.ErrInternal(fmt.Errorf("load member last_read_seq: %w", err))
		}

		if reqLastReadSeq > convLastSeq {
			return domain.ErrInvalidArgument("已读序号不能超过会话最新消息序号")
		}

		if reqLastReadSeq <= currentReadSeq {
			updated = false
			newSeq = currentReadSeq
			return nil
		}

		if _, err := tx.ExecContext(ctx, `
			UPDATE conversation_members
			SET last_read_seq = ?, last_read_at_ms = ?
			WHERE conversation_id = ? AND user_id = ?`,
			reqLastReadSeq, nowMs, convID, userID,
		); err != nil {
			return domain.ErrInternal(fmt.Errorf("update member last_read_seq: %w", err))
		}

		eventID, err = r.AppendConversationEventTx(ctx, tx, convID, "read.receipt", map[string]any{
			"conversation_id": convID,
			"user_id":         userID,
			"last_read_seq":   reqLastReadSeq,
			"read_at_ms":      nowMs,
		}, nowMs)
		if err != nil {
			return err
		}

		updated = true
		newSeq = reqLastReadSeq
		return nil
	})
	if err != nil {
		return false, 0, 0, err
	}
	return updated, newSeq, eventID, nil
}

// GetMessageReaders splits non-sender conversation members into read_members (last_read_seq >= msg.seq)
// and unread_members (last_read_seq < msg.seq).
func (r *Repository) GetMessageReaders(ctx context.Context, convID, msgID string) (*domain.MessageReadersDTO, error) {
	var (
		seq      int64
		senderID string
	)
	err := r.store.Read.QueryRowContext(
		ctx,
		`SELECT seq, sender_id FROM messages WHERE id = ? AND conversation_id = ?`,
		msgID, convID,
	).Scan(&seq, &senderID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound("消息不存在")
	}
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("query message for readers: %w", err))
	}

	const q = `
		SELECT cm.user_id, u.username, u.display_name, cm.last_read_seq, cm.last_read_at_ms
		FROM conversation_members cm
		JOIN users u ON u.id = cm.user_id
		WHERE cm.conversation_id = ? AND cm.user_id <> ?
		ORDER BY cm.joined_at_ms ASC, cm.user_id ASC`

	rows, err := r.store.Read.QueryContext(ctx, q, convID, senderID)
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("list message readers: %w", err))
	}
	defer rows.Close()

	dto := &domain.MessageReadersDTO{
		MessageID:     msgID,
		Seq:           seq,
		ReadMembers:   make([]domain.ReaderDTO, 0),
		UnreadMembers: make([]domain.ReaderDTO, 0),
	}

	for rows.Next() {
		var (
			item         domain.ReaderDTO
			lastReadAtMs sql.NullInt64
		)
		if err := rows.Scan(&item.UserID, &item.Username, &item.DisplayName, &item.LastReadSeq, &lastReadAtMs); err != nil {
			return nil, domain.ErrInternal(fmt.Errorf("scan message reader: %w", err))
		}
		item.LastReadAtMs = nullableInt64(lastReadAtMs)
		if item.LastReadSeq >= seq {
			dto.ReadMembers = append(dto.ReadMembers, item)
		} else {
			dto.UnreadMembers = append(dto.UnreadMembers, item)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("iterate message readers: %w", err))
	}
	return dto, nil
}

// AppendConversationEventTx writes a control event to conversation_events inside an active write transaction.
func (r *Repository) AppendConversationEventTx(ctx context.Context, tx *sql.Tx, convID, eventType string, payload any, nowMs int64) (int64, error) {
	payloadJSON, err := marshalJSONString(payload)
	if err != nil {
		return 0, domain.ErrInternal(err)
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO conversation_events (conversation_id, event_type, payload_json, created_at_ms)
		VALUES (?, ?, ?, ?)`,
		convID, eventType, payloadJSON, nowMs,
	)
	if err != nil {
		return 0, domain.ErrInternal(fmt.Errorf("append conversation event: %w", err))
	}
	eventID, err := res.LastInsertId()
	if err != nil {
		return 0, domain.ErrInternal(fmt.Errorf("get conversation event id: %w", err))
	}
	return eventID, nil
}

// ListSyncEventsForUser returns incremental conversation events (event_id > afterEventID)
// strictly scoped to conversations the user belongs to.
func (r *Repository) ListSyncEventsForUser(ctx context.Context, userID string, afterEventID int64, limit int) ([]domain.ConversationEvent, bool, error) {
	if limit <= 0 {
		limit = 200
	}
	if limit > 500 {
		limit = 500
	}
	fetchLimit := limit + 1

	const q = `
		SELECT ce.event_id, ce.conversation_id, ce.event_type, ce.payload_json, ce.created_at_ms
		FROM conversation_events ce
		JOIN conversation_members cm ON cm.conversation_id = ce.conversation_id
		WHERE cm.user_id = ? AND ce.event_id > ?
		ORDER BY ce.event_id ASC
		LIMIT ?`

	rows, err := r.store.Read.QueryContext(ctx, q, userID, afterEventID, fetchLimit)
	if err != nil {
		return nil, false, domain.ErrInternal(fmt.Errorf("list sync events: %w", err))
	}
	defer rows.Close()

	events := make([]domain.ConversationEvent, 0, limit)
	for rows.Next() {
		var ev domain.ConversationEvent
		if err := rows.Scan(&ev.EventID, &ev.ConversationID, &ev.EventType, &ev.PayloadJSON, &ev.CreatedAtMs); err != nil {
			return nil, false, domain.ErrInternal(fmt.Errorf("scan sync event: %w", err))
		}
		events = append(events, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, false, domain.ErrInternal(fmt.Errorf("iterate sync events: %w", err))
	}

	hasMore := false
	if len(events) > limit {
		hasMore = true
		events = events[:limit]
	}
	return events, hasMore, nil
}

// GetLatestEventIDForUser returns the highest event_id visible to userID (or 0 if none).
func (r *Repository) GetLatestEventIDForUser(ctx context.Context, userID string) (int64, error) {
	var latest int64
	err := r.store.Read.QueryRowContext(ctx, `
		SELECT COALESCE(MAX(ce.event_id), 0)
		FROM conversation_events ce
		JOIN conversation_members cm ON cm.conversation_id = ce.conversation_id
		WHERE cm.user_id = ?`,
		userID,
	).Scan(&latest)
	if err != nil {
		return 0, domain.ErrInternal(fmt.Errorf("get latest event id: %w", err))
	}
	return latest, nil
}
