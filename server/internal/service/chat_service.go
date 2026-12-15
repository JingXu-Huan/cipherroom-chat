package service

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"chat-server/internal/domain"
)

const (
	msgSaltBytes    = 32
	maxClientMsgLen = 128
)

// ChatService handles conversations, encrypted message delivery, 2-minute recall,
// read watermarks, offline event sync, and one-time WebSocket ticket issuance.
type ChatService struct {
	d    *Deps
	auth *AuthService
}

// ConversationsResult is returned by GET /api/v1/conversations.
type ConversationsResult struct {
	Conversations []domain.ConversationSummaryDTO `json:"conversations"`
	LatestEventID int64                           `json:"latest_event_id"`
}

// MessagesResult is returned by GET /api/v1/conversations/:id/messages.
type MessagesResult struct {
	Messages []domain.MessageDTO `json:"messages"`
	HasMore  bool                `json:"has_more"`
}

// SendMessageInput is the payload for POST /api/v1/conversations/:id/messages.
type SendMessageInput struct {
	ClientMsgID   string            `json:"client_msg_id"`
	MsgType       string            `json:"msg_type"`
	KeyEpoch      int               `json:"key_epoch"`
	KeyMeta       *domain.DmKeyMeta `json:"key_meta"`
	CiphertextB64 string            `json:"ciphertext_b64"`
	NonceB64      string            `json:"nonce_b64"`
	MsgSaltB64    string            `json:"msg_salt_b64"`
}

// RecallMessageResult is returned by POST /api/v1/conversations/:id/messages/:msg_id/recall.
type RecallMessageResult struct {
	MessageID      string `json:"message_id"`
	ConversationID string `json:"conversation_id"`
	Seq            int64  `json:"seq"`
	Status         string `json:"status"`
	RecalledAtMs   int64  `json:"recalled_at_ms"`
}

// MarkReadResult is returned by POST /api/v1/conversations/:id/read.
type MarkReadResult struct {
	ConversationID string `json:"conversation_id"`
	LastReadSeq    int64  `json:"last_read_seq"`
	LastReadAtMs   int64  `json:"last_read_at_ms"`
}

// SyncEventsResult is returned by GET /api/v1/sync.
type SyncEventsResult struct {
	Events        []domain.SyncEventDTO `json:"events"`
	LatestEventID int64                 `json:"latest_event_id"`
	HasMore       bool                  `json:"has_more"`
}

// WSTicketResult is returned by POST /api/v1/ws/ticket.
type WSTicketResult struct {
	Ticket      string `json:"ticket"`
	ExpiresAtMs int64  `json:"expires_at_ms"`
}

// ListConversations returns all conversation summaries and the latest sync cursor for userID.
func (s *ChatService) ListConversations(ctx context.Context, userID string) (*ConversationsResult, error) {
	summaries, err := s.d.Repo.ListConversationSummariesForUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	latestEventID, err := s.d.Repo.GetLatestEventIDForUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	return &ConversationsResult{
		Conversations: summaries,
		LatestEventID: latestEventID,
	}, nil
}

// ListMessages returns paginated encrypted messages ordered by seq ASC for a conversation member.
func (s *ChatService) ListMessages(ctx context.Context, userID, convID string, beforeSeq, afterSeq int64, limit int) (*MessagesResult, error) {
	if beforeSeq < 0 || afterSeq < 0 {
		return nil, domain.ErrInvalidArgument("分页序号不能为负数")
	}
	if err := s.requireConversationMember(ctx, convID, userID); err != nil {
		return nil, err
	}
	msgs, hasMore, err := s.d.Repo.ListMessages(ctx, convID, beforeSeq, afterSeq, limit)
	if err != nil {
		return nil, err
	}
	dtos := make([]domain.MessageDTO, 0, len(msgs))
	for _, m := range msgs {
		dtos = append(dtos, m.ToDTO())
	}
	return &MessagesResult{
		Messages: dtos,
		HasMore:  hasMore,
	}, nil
}

// SendMessage validates E2EE ciphertext constraints, conversation policy (friendship/group epoch/ban),
// persists the message idempotently, and broadcasts message.new to all conversation members.
func (s *ChatService) SendMessage(ctx context.Context, actor *domain.User, convID string, in SendMessageInput) (*domain.MessageDTO, error) {
	if err := requireKeyInitialized(actor); err != nil {
		return nil, err
	}
	if err := s.d.allowRate("send_msg:user:"+actor.ID, 30, 10*time.Second); err != nil {
		return nil, err
	}

	clientMsgID := strings.TrimSpace(in.ClientMsgID)
	if clientMsgID == "" || len(clientMsgID) > maxClientMsgLen {
		return nil, domain.ErrInvalidArgument("client_msg_id 不能为空且不超过 128 字符")
	}

	if in.MsgType != domain.MsgTypeText {
		return nil, domain.NewAppError(http.StatusBadRequest, domain.CodeUnsupportedMsgType, "当前仅支持 text 文字与 Emoji 消息")
	}

	ciphertext, err := decodeBase64Strict(in.CiphertextB64)
	if err != nil {
		return nil, domain.ErrInvalidArgument("ciphertext_b64 格式无效")
	}
	if len(ciphertext) == 0 {
		return nil, domain.ErrInvalidArgument("密文内容不能为空")
	}
	if len(ciphertext) > domain.MaxCiphertextBytes {
		return nil, domain.NewAppError(http.StatusBadRequest, domain.CodeMessageTooLarge, "消息密文超过最大允许长度（24KB）")
	}

	nonce, err := decodeBase64Strict(in.NonceB64)
	if err != nil || len(nonce) != gcmNonceBytes {
		return nil, domain.ErrInvalidArgument("nonce_b64 必须为 12 字节 Base64")
	}
	msgSalt, err := decodeBase64Strict(in.MsgSaltB64)
	if err != nil || len(msgSalt) != msgSaltBytes {
		return nil, domain.ErrInvalidArgument("msg_salt_b64 必须为 32 字节 Base64")
	}

	conv, err := s.d.Repo.GetConversationByID(ctx, convID)
	if err != nil {
		return nil, err
	}

	isMember, err := s.d.Repo.IsConversationMember(ctx, convID, actor.ID)
	if err != nil {
		return nil, err
	}
	if !isMember {
		return nil, domain.ErrForbidden("您不是该会话成员")
	}

	nowMs := s.d.Clock.NowMs()
	var (
		keyMetaJSON *string
		memberIDs   []string
	)

	switch conv.Type {
	case domain.ConversationTypeDirect:
		if in.KeyEpoch != 0 {
			return nil, domain.ErrInvalidArgument("单聊消息 key_epoch 必须为 0")
		}
		if in.KeyMeta == nil || in.KeyMeta.SenderKeyVersion <= 0 || in.KeyMeta.PeerKeyVersion <= 0 {
			return nil, domain.ErrInvalidArgument("单聊消息必须提供合法的 key_meta")
		}
		metaBytes, err := json.Marshal(in.KeyMeta)
		if err != nil {
			return nil, domain.ErrInternal(err)
		}
		metaStr := string(metaBytes)
		keyMetaJSON = &metaStr

		memberIDs, err = s.d.Repo.ListMemberIDs(ctx, convID)
		if err != nil {
			return nil, err
		}
		var peerID string
		for _, uid := range memberIDs {
			if uid != actor.ID {
				peerID = uid
				break
			}
		}
		if peerID == "" {
			return nil, domain.ErrForbidden("单聊会话成员异常")
		}

		areFriends, err := s.d.Repo.AreFriends(ctx, actor.ID, peerID)
		if err != nil {
			return nil, err
		}
		if !areFriends {
			return nil, domain.NewAppError(http.StatusForbidden, domain.CodeNotFriends, "对方已不是您的好友，无法发送消息")
		}

		// Ensure peer is not currently banned (resolving lazy expiration if any).
		if err := s.ensurePeerNotBanned(ctx, peerID, nowMs); err != nil {
			return nil, err
		}

	case domain.ConversationTypeGroup:
		if banned, reason := s.d.BannedGroups.IsBanned(convID); banned {
			return nil, errGroupBanned(reason)
		}
		grp, err := s.d.Repo.GetGroupByID(ctx, convID)
		if err != nil {
			return nil, err
		}
		if grp.Status == domain.GroupStatusBanned {
			reason := derefString(grp.BanReason)
			s.d.BannedGroups.SetBanned(convID, reason)
			return nil, errGroupBanned(reason)
		}
		if grp.Status == domain.GroupStatusDisbanded {
			return nil, domain.ErrForbidden("群组已解散，无法发送消息")
		}

		if grp.NeedsKeyRotation || grp.CurrentKeyEpoch <= 0 || in.KeyEpoch != grp.CurrentKeyEpoch {
			return nil, domain.ErrConflict(domain.CodeGroupKeyRotationRequired, "群密钥需要轮换或已更新，请同步最新群密钥后重试").
				WithDetails(map[string]any{
					"current_key_epoch":  grp.CurrentKeyEpoch,
					"needs_key_rotation": grp.NeedsKeyRotation,
				})
		}

		memberIDs, err = s.d.Repo.ListMemberIDs(ctx, convID)
		if err != nil {
			return nil, err
		}

	default:
		return nil, domain.ErrInternal(nil)
	}

	msg := &domain.Message{
		ConversationID: convID,
		ClientMsgID:    clientMsgID,
		SenderID:       actor.ID,
		MsgType:        domain.MsgTypeText,
		KeyEpoch:       in.KeyEpoch,
		KeyMetaJSON:    keyMetaJSON,
		Ciphertext:     ciphertext,
		Nonce:          nonce,
		MsgSalt:        msgSalt,
		Status:         domain.MsgStatusNormal,
		CreatedAtMs:    nowMs,
	}

	stored, deduplicated, err := s.d.Repo.InsertMessageTx(ctx, msg)
	if err != nil {
		return nil, err
	}

	dto := stored.ToDTO()
	if !deduplicated {
		s.d.Hub.SendToUsers(memberIDs, domain.WSFrame{
			Type: "message.new",
			Ts:   stored.CreatedAtMs,
			Payload: map[string]any{
				"message": dto,
			},
		})
	}
	return &dto, nil
}

// RecallMessage enforces server-authoritative 2-minute recall and broadcasts message.recalled.
func (s *ChatService) RecallMessage(ctx context.Context, actor *domain.User, convID, msgID string) (*RecallMessageResult, error) {
	conv, err := s.d.Repo.GetConversationByID(ctx, convID)
	if err != nil {
		return nil, err
	}
	isMember, err := s.d.Repo.IsConversationMember(ctx, convID, actor.ID)
	if err != nil {
		return nil, err
	}
	if !isMember {
		return nil, domain.ErrForbidden("您不是该会话成员")
	}

	if conv.Type == domain.ConversationTypeGroup {
		if banned, reason := s.d.BannedGroups.IsBanned(convID); banned {
			return nil, errGroupBanned(reason)
		}
		grp, err := s.d.Repo.GetGroupByID(ctx, convID)
		if err != nil {
			return nil, err
		}
		if grp.Status == domain.GroupStatusBanned {
			reason := derefString(grp.BanReason)
			s.d.BannedGroups.SetBanned(convID, reason)
			return nil, errGroupBanned(reason)
		}
		if grp.Status == domain.GroupStatusDisbanded {
			return nil, domain.ErrForbidden("群组已解散，无法撤回消息")
		}
	}

	nowMs := s.d.Clock.NowMs()
	updated, eventID, alreadyRecalled, err := s.d.Repo.RecallMessageTx(ctx, convID, msgID, actor.ID, nowMs, domain.RecallWindowMs)
	if err != nil {
		return nil, err
	}

	recalledAt := nowMs
	if updated.RecalledAtMs != nil {
		recalledAt = *updated.RecalledAtMs
	}

	if !alreadyRecalled {
		memberIDs, _ := s.d.Repo.ListMemberIDs(ctx, convID)
		s.d.Hub.SendToUsers(memberIDs, domain.WSFrame{
			Type: "message.recalled",
			Ts:   recalledAt,
			Payload: map[string]any{
				"event_id":        eventID,
				"conversation_id": convID,
				"message_id":      updated.ID,
				"seq":             updated.Seq,
				"recalled_by":     actor.ID,
				"recalled_at_ms":  recalledAt,
			},
		})
	}

	return &RecallMessageResult{
		MessageID:      updated.ID,
		ConversationID: convID,
		Seq:            updated.Seq,
		Status:         domain.MsgStatusRecalled,
		RecalledAtMs:   recalledAt,
	}, nil
}

// MarkRead monotonically advances userID's read watermark and broadcasts read.receipt
// to other conversation members whenever the watermark strictly advances.
func (s *ChatService) MarkRead(ctx context.Context, userID, convID string, lastReadSeq int64) (*MarkReadResult, error) {
	nowMs := s.d.Clock.NowMs()
	updated, newSeq, eventID, err := s.d.Repo.UpdateReadCursorTx(ctx, convID, userID, lastReadSeq, nowMs)
	if err != nil {
		return nil, err
	}

	if updated {
		memberIDs, _ := s.d.Repo.ListMemberIDs(ctx, convID)
		others := make([]string, 0, len(memberIDs))
		for _, uid := range memberIDs {
			if uid != userID {
				others = append(others, uid)
			}
		}
		if len(others) > 0 {
			s.d.Hub.SendToUsers(others, domain.WSFrame{
				Type: "read.receipt",
				Ts:   nowMs,
				Payload: map[string]any{
					"event_id":        eventID,
					"conversation_id": convID,
					"user_id":         userID,
					"last_read_seq":   newSeq,
					"read_at_ms":      nowMs,
				},
			})
		}
		return &MarkReadResult{
			ConversationID: convID,
			LastReadSeq:    newSeq,
			LastReadAtMs:   nowMs,
		}, nil
	}

	var readAtMs int64
	if m, getErr := s.d.Repo.GetMember(ctx, convID, userID); getErr == nil && m.LastReadAtMs != nil {
		readAtMs = *m.LastReadAtMs
	}
	return &MarkReadResult{
		ConversationID: convID,
		LastReadSeq:    newSeq,
		LastReadAtMs:   readAtMs,
	}, nil
}

// GetMessageReaders returns the read and unread member lists for a specific message.
func (s *ChatService) GetMessageReaders(ctx context.Context, userID, convID, msgID string) (*domain.MessageReadersDTO, error) {
	if err := s.requireConversationMember(ctx, convID, userID); err != nil {
		return nil, err
	}
	return s.d.Repo.GetMessageReaders(ctx, convID, msgID)
}

// SyncEvents returns incremental conversation control events visible to userID after afterEventID.
func (s *ChatService) SyncEvents(ctx context.Context, userID string, afterEventID int64, limit int) (*SyncEventsResult, error) {
	if afterEventID < 0 {
		return nil, domain.ErrInvalidArgument("after_event_id 不能为负数")
	}
	events, hasMore, err := s.d.Repo.ListSyncEventsForUser(ctx, userID, afterEventID, limit)
	if err != nil {
		return nil, err
	}
	latestEventID, err := s.d.Repo.GetLatestEventIDForUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	dtos := make([]domain.SyncEventDTO, 0, len(events))
	for i := range events {
		dtos = append(dtos, events[i].ToDTO())
	}
	return &SyncEventsResult{
		Events:        dtos,
		LatestEventID: latestEventID,
		HasMore:       hasMore,
	}, nil
}

// IssueWSTicket issues a short-lived one-time WebSocket handshake ticket for userID.
func (s *ChatService) IssueWSTicket(ctx context.Context, userID string) (*WSTicketResult, error) {
	ticket, expiresAtMs, err := s.d.Tickets.Issue(userID)
	if err != nil {
		return nil, domain.ErrInternal(err)
	}
	return &WSTicketResult{
		Ticket:      ticket,
		ExpiresAtMs: expiresAtMs,
	}, nil
}

func (s *ChatService) requireConversationMember(ctx context.Context, convID, userID string) error {
	isMember, err := s.d.Repo.IsConversationMember(ctx, convID, userID)
	if err != nil {
		return err
	}
	if isMember {
		return nil
	}
	if _, err := s.d.Repo.GetConversationByID(ctx, convID); err != nil {
		return err
	}
	return domain.ErrForbidden("您不是该会话成员")
}

func (s *ChatService) ensurePeerNotBanned(ctx context.Context, peerID string, nowMs int64) error {
	if banned, entry, expired := s.d.BannedUsers.IsBanned(peerID, nowMs); expired {
		_, _ = s.d.Repo.ClearExpiredBan(ctx, peerID, nowMs)
		s.d.BannedUsers.Unban(peerID)
	} else if banned {
		return domain.NewAppError(http.StatusForbidden, domain.CodeUserBanned, "对方账号已被封禁，无法发送消息").
			WithDetails(map[string]any{
				"ban_reason":      entry.Reason,
				"banned_until_ms": entry.UntilMs,
			})
	}

	peer, err := s.d.Repo.GetUserByID(ctx, peerID)
	if err != nil {
		return err
	}
	if peer.Status == domain.UserStatusBanned {
		if peer.BannedUntilMs != nil && *peer.BannedUntilMs <= nowMs {
			_, _ = s.d.Repo.ClearExpiredBan(ctx, peer.ID, nowMs)
			s.d.BannedUsers.Unban(peer.ID)
			return nil
		}
		reason := derefString(peer.BanReason)
		s.d.BannedUsers.SetBanned(peer.ID, reason, peer.BannedUntilMs)
		return domain.NewAppError(http.StatusForbidden, domain.CodeUserBanned, "对方账号已被封禁，无法发送消息").
			WithDetails(map[string]any{
				"ban_reason":      reason,
				"banned_until_ms": peer.BannedUntilMs,
			})
	}
	return nil
}
