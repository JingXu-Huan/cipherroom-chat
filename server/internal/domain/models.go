package domain

import (
	"encoding/base64"
	"encoding/json"
)

const (
	RoleUser       = "user"
	RoleSuperAdmin = "super_admin"

	UserStatusActive = "active"
	UserStatusBanned = "banned"

	GroupStatusActive    = "active"
	GroupStatusBanned    = "banned"
	GroupStatusDisbanded = "disbanded"

	GroupPolicyOpen       = "open"
	GroupPolicyApproval   = "approval"
	GroupPolicyInviteOnly = "invite_only"

	MemberRoleOwner  = "owner"
	MemberRoleAdmin  = "admin"
	MemberRoleMember = "member"

	ConversationTypeDirect = "direct"
	ConversationTypeGroup  = "group"

	MsgTypeText = "text"

	MsgStatusNormal   = "normal"
	MsgStatusRecalled = "recalled"

	FriendReqPending  = "pending"
	FriendReqAccepted = "accepted"
	FriendReqRejected = "rejected"
	FriendReqCanceled = "canceled"

	GroupReqPending  = "pending"
	GroupReqAccepted = "accepted"
	GroupReqRejected = "rejected"

	MaxCiphertextBytes = 24576 // 24 KB
	RecallWindowMs     = 120_000
)

type User struct {
	ID             string
	Username       string
	UsernameLower  string
	DisplayName    string
	AuthSalt       []byte
	PasswordHash   string
	SystemRole     string
	KeyInitialized bool
	Status         string
	BanReason      *string
	BannedUntilMs  *int64
	BannedBy       *string
	CreatedAtMs    int64
	UpdatedAtMs    int64
}

type UserDTO struct {
	ID             string  `json:"id"`
	Username       string  `json:"username"`
	DisplayName    string  `json:"display_name"`
	SystemRole     string  `json:"system_role"`
	KeyInitialized bool    `json:"key_initialized"`
	Status         string  `json:"status"`
	BanReason      *string `json:"ban_reason"`
	BannedUntilMs  *int64  `json:"banned_until_ms"`
	CreatedAtMs    int64   `json:"created_at_ms"`
}

func (u *User) ToDTO() UserDTO {
	return UserDTO{
		ID:             u.ID,
		Username:       u.Username,
		DisplayName:    u.DisplayName,
		SystemRole:     u.SystemRole,
		KeyInitialized: u.KeyInitialized,
		Status:         u.Status,
		BanReason:      u.BanReason,
		BannedUntilMs:  u.BannedUntilMs,
		CreatedAtMs:    u.CreatedAtMs,
	}
}

type Session struct {
	TokenHash    []byte
	UserID       string
	IP           string
	UserAgent    string
	ExpiresAtMs  int64
	CreatedAtMs  int64
	LastActiveMs int64
}

type UserKey struct {
	UserID          string
	IdentitySignPub []byte
	IdentityDHPub   []byte
	DHPubSignature  []byte
	KeyVersion      int
	CreatedAtMs     int64
	UpdatedAtMs     int64
}

type KeyBundleDTO struct {
	UserID             string `json:"user_id"`
	Username           string `json:"username"`
	DisplayName        string `json:"display_name"`
	IdentitySignPubB64 string `json:"identity_sign_pub_b64"`
	IdentityDHPubB64   string `json:"identity_dh_pub_b64"`
	DHPubSignatureB64  string `json:"dh_pub_signature_b64"`
	KeyVersion         int    `json:"key_version"`
}

type KdfParams struct {
	M uint32 `json:"m"`
	T uint32 `json:"t"`
	P uint8  `json:"p"`
}

type UserKeyBackup struct {
	UserID        string
	EncryptedBlob []byte
	CipherNonce   []byte
	KdfAlg        string
	KdfSalt       []byte
	KdfParamsJSON string
	KeyVersion    int
	UpdatedAtMs   int64
}

type KeyBackupDTO struct {
	EncryptedBlobB64 string    `json:"encrypted_blob_b64"`
	CipherNonceB64   string    `json:"cipher_nonce_b64"`
	KdfAlg           string    `json:"kdf_alg"`
	KdfSaltB64       string    `json:"kdf_salt_b64"`
	KdfParams        KdfParams `json:"kdf_params"`
	KeyVersion       int       `json:"key_version"`
	UpdatedAtMs      int64     `json:"updated_at_ms"`
}

func (b *UserKeyBackup) ToDTO() KeyBackupDTO {
	var kp KdfParams
	_ = json.Unmarshal([]byte(b.KdfParamsJSON), &kp)
	return KeyBackupDTO{
		EncryptedBlobB64: base64.StdEncoding.EncodeToString(b.EncryptedBlob),
		CipherNonceB64:   base64.StdEncoding.EncodeToString(b.CipherNonce),
		KdfAlg:           b.KdfAlg,
		KdfSaltB64:       base64.StdEncoding.EncodeToString(b.KdfSalt),
		KdfParams:        kp,
		KeyVersion:       b.KeyVersion,
		UpdatedAtMs:      b.UpdatedAtMs,
	}
}

type FriendRequest struct {
	ID              string `json:"id"`
	FromUserID      string `json:"from_user_id"`
	FromUsername    string `json:"from_username"`
	FromDisplayName string `json:"from_display_name"`
	ToUserID        string `json:"to_user_id"`
	ToUsername      string `json:"to_username"`
	ToDisplayName   string `json:"to_display_name"`
	Note            string `json:"note"`
	Status          string `json:"status"`
	CreatedAtMs     int64  `json:"created_at_ms"`
	UpdatedAtMs     int64  `json:"updated_at_ms"`
}

type FriendDTO struct {
	UserID         string `json:"user_id"`
	Username       string `json:"username"`
	DisplayName    string `json:"display_name"`
	Remark         string `json:"remark"`
	Status         string `json:"status"`
	ConversationID string `json:"conversation_id"`
	CreatedAtMs    int64  `json:"created_at_ms"`
}

type Conversation struct {
	ID          string
	Type        string
	DirectKey   *string
	LastSeq     int64
	CreatedAtMs int64
	UpdatedAtMs int64
}

type Group struct {
	ConversationID   string
	Name             string
	Description      string
	OwnerID          string
	JoinPolicy       string
	MaxMembers       int
	CurrentKeyEpoch  int
	NeedsKeyRotation bool
	Status           string
	BanReason        *string
	BannedAtMs       *int64
	BannedBy         *string
	CreatedAtMs      int64
	UpdatedAtMs      int64
}

type GroupMemberDTO struct {
	UserID       string `json:"user_id"`
	Username     string `json:"username"`
	DisplayName  string `json:"display_name"`
	Role         string `json:"role"`
	LastReadSeq  int64  `json:"last_read_seq"`
	LastReadAtMs *int64 `json:"last_read_at_ms"`
	JoinedAtMs   int64  `json:"joined_at_ms"`
	UserStatus   string `json:"user_status"`
}

type GroupDetailDTO struct {
	ID               string           `json:"id"`
	Name             string           `json:"name"`
	Description      string           `json:"description"`
	OwnerID          string           `json:"owner_id"`
	JoinPolicy       string           `json:"join_policy"`
	MaxMembers       int              `json:"max_members"`
	CurrentKeyEpoch  int              `json:"current_key_epoch"`
	NeedsKeyRotation bool             `json:"needs_key_rotation"`
	Status           string           `json:"status"`
	BanReason        *string          `json:"ban_reason"`
	CreatedAtMs      int64            `json:"created_at_ms"`
	Members          []GroupMemberDTO `json:"members"`
}

type GroupJoinRequest struct {
	ID          string  `json:"id"`
	GroupID     string  `json:"group_id"`
	UserID      string  `json:"user_id"`
	Username    string  `json:"username"`
	DisplayName string  `json:"display_name"`
	InviterID   *string `json:"inviter_id"`
	Note        string  `json:"note"`
	Status      string  `json:"status"`
	ReviewedBy  *string `json:"reviewed_by"`
	CreatedAtMs int64   `json:"created_at_ms"`
	UpdatedAtMs int64   `json:"updated_at_ms"`
}

type ConversationMember struct {
	ConversationID string
	UserID         string
	Role           string
	LastReadSeq    int64
	LastReadAtMs   *int64
	JoinedAtMs     int64
}

type MemberReadStateDTO struct {
	UserID       string `json:"user_id"`
	LastReadSeq  int64  `json:"last_read_seq"`
	LastReadAtMs *int64 `json:"last_read_at_ms"`
}

type GroupKeyEnvelope struct {
	GroupID             string
	KeyEpoch            int
	RecipientUserID     string
	RecipientKeyVersion int
	SenderUserID        string
	EphemeralPub        []byte
	EncryptedGroupKey   []byte
	Nonce               []byte
	Signature           []byte
	CreatedAtMs         int64
}

type GroupKeyEnvelopeDTO struct {
	GroupID              string `json:"group_id"`
	KeyEpoch             int    `json:"key_epoch"`
	RecipientUserID      string `json:"recipient_user_id"`
	RecipientKeyVersion  int    `json:"recipient_key_version"`
	SenderUserID         string `json:"sender_user_id"`
	EphemeralPubB64      string `json:"ephemeral_pub_b64"`
	EncryptedGroupKeyB64 string `json:"encrypted_group_key_b64"`
	NonceB64             string `json:"nonce_b64"`
	SignatureB64         string `json:"signature_b64"`
	CreatedAtMs          int64  `json:"created_at_ms"`
}

func (e *GroupKeyEnvelope) ToDTO() GroupKeyEnvelopeDTO {
	return GroupKeyEnvelopeDTO{
		GroupID:              e.GroupID,
		KeyEpoch:             e.KeyEpoch,
		RecipientUserID:      e.RecipientUserID,
		RecipientKeyVersion:  e.RecipientKeyVersion,
		SenderUserID:         e.SenderUserID,
		EphemeralPubB64:      base64.StdEncoding.EncodeToString(e.EphemeralPub),
		EncryptedGroupKeyB64: base64.StdEncoding.EncodeToString(e.EncryptedGroupKey),
		NonceB64:             base64.StdEncoding.EncodeToString(e.Nonce),
		SignatureB64:         base64.StdEncoding.EncodeToString(e.Signature),
		CreatedAtMs:          e.CreatedAtMs,
	}
}

type DmKeyMeta struct {
	SenderKeyVersion int `json:"sender_key_version"`
	PeerKeyVersion   int `json:"peer_key_version"`
}

type Message struct {
	ID             string
	ConversationID string
	Seq            int64
	ClientMsgID    string
	SenderID       string
	MsgType        string
	KeyEpoch       int
	KeyMetaJSON    *string
	Ciphertext     []byte
	Nonce          []byte
	MsgSalt        []byte
	Status         string
	CreatedAtMs    int64
	RecalledAtMs   *int64
}

type MessageDTO struct {
	ID             string     `json:"id"`
	ConversationID string     `json:"conversation_id"`
	Seq            int64      `json:"seq"`
	ClientMsgID    string     `json:"client_msg_id"`
	SenderID       string     `json:"sender_id"`
	MsgType        string     `json:"msg_type"`
	KeyEpoch       int        `json:"key_epoch"`
	KeyMeta        *DmKeyMeta `json:"key_meta"`
	CiphertextB64  *string    `json:"ciphertext_b64"`
	NonceB64       *string    `json:"nonce_b64"`
	MsgSaltB64     *string    `json:"msg_salt_b64"`
	Status         string     `json:"status"`
	CreatedAtMs    int64      `json:"created_at_ms"`
	RecalledAtMs   *int64     `json:"recalled_at_ms"`
}

func (m *Message) ToDTO() MessageDTO {
	dto := MessageDTO{
		ID:             m.ID,
		ConversationID: m.ConversationID,
		Seq:            m.Seq,
		ClientMsgID:    m.ClientMsgID,
		SenderID:       m.SenderID,
		MsgType:        m.MsgType,
		KeyEpoch:       m.KeyEpoch,
		Status:         m.Status,
		CreatedAtMs:    m.CreatedAtMs,
		RecalledAtMs:   m.RecalledAtMs,
	}
	if m.KeyMetaJSON != nil && *m.KeyMetaJSON != "" {
		var km DmKeyMeta
		if err := json.Unmarshal([]byte(*m.KeyMetaJSON), &km); err == nil {
			dto.KeyMeta = &km
		}
	}
	if len(m.Ciphertext) > 0 {
		s := base64.StdEncoding.EncodeToString(m.Ciphertext)
		dto.CiphertextB64 = &s
	}
	if len(m.Nonce) > 0 {
		s := base64.StdEncoding.EncodeToString(m.Nonce)
		dto.NonceB64 = &s
	}
	if len(m.MsgSalt) > 0 {
		s := base64.StdEncoding.EncodeToString(m.MsgSalt)
		dto.MsgSaltB64 = &s
	}
	return dto
}

type ConversationPeerDTO struct {
	UserID      string `json:"user_id"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	Remark      string `json:"remark"`
	Status      string `json:"status"`
	IsFriend    bool   `json:"is_friend"`
}

type ConversationGroupMetaDTO struct {
	Name             string  `json:"name"`
	Status           string  `json:"status"`
	BanReason        *string `json:"ban_reason"`
	CurrentKeyEpoch  int     `json:"current_key_epoch"`
	NeedsKeyRotation bool    `json:"needs_key_rotation"`
	MemberCount      int     `json:"member_count"`
	MyRole           string  `json:"my_role"`
}

type ConversationSummaryDTO struct {
	ID               string                    `json:"id"`
	Type             string                    `json:"type"`
	LastSeq          int64                     `json:"last_seq"`
	MyLastReadSeq    int64                     `json:"my_last_read_seq"`
	UnreadCount      int64                     `json:"unread_count"`
	UpdatedAtMs      int64                     `json:"updated_at_ms"`
	Peer             *ConversationPeerDTO      `json:"peer,omitempty"`
	Group            *ConversationGroupMetaDTO `json:"group,omitempty"`
	MembersReadState []MemberReadStateDTO      `json:"members_read_state"`
	LastMessage      *MessageDTO               `json:"last_message"`
}

type ReaderDTO struct {
	UserID       string `json:"user_id"`
	Username     string `json:"username"`
	DisplayName  string `json:"display_name"`
	LastReadSeq  int64  `json:"last_read_seq"`
	LastReadAtMs *int64 `json:"last_read_at_ms"`
}

type MessageReadersDTO struct {
	MessageID     string      `json:"message_id"`
	Seq           int64       `json:"seq"`
	ReadMembers   []ReaderDTO `json:"read_members"`
	UnreadMembers []ReaderDTO `json:"unread_members"`
}

type ConversationEvent struct {
	EventID        int64
	ConversationID string
	EventType      string
	PayloadJSON    string
	CreatedAtMs    int64
}

type SyncEventDTO struct {
	EventID        int64           `json:"event_id"`
	ConversationID string          `json:"conversation_id"`
	EventType      string          `json:"event_type"`
	Payload        json.RawMessage `json:"payload"`
	CreatedAtMs    int64           `json:"created_at_ms"`
}

func (e *ConversationEvent) ToDTO() SyncEventDTO {
	return SyncEventDTO{
		EventID:        e.EventID,
		ConversationID: e.ConversationID,
		EventType:      e.EventType,
		Payload:        json.RawMessage(e.PayloadJSON),
		CreatedAtMs:    e.CreatedAtMs,
	}
}

type AdminGroupDTO struct {
	ID            string  `json:"id"`
	Name          string  `json:"name"`
	Description   string  `json:"description"`
	OwnerID       string  `json:"owner_id"`
	OwnerUsername string  `json:"owner_username"`
	MemberCount   int     `json:"member_count"`
	Status        string  `json:"status"`
	BanReason     *string `json:"ban_reason"`
	BannedAtMs    *int64  `json:"banned_at_ms"`
	CreatedAtMs   int64   `json:"created_at_ms"`
}

type AuditLog struct {
	ID            string
	AdminID       string
	AdminUsername string
	Action        string
	TargetType    string
	TargetID      string
	Reason        string
	MetadataJSON  string
	CreatedAtMs   int64
}

type AuditLogDTO struct {
	ID            string          `json:"id"`
	AdminID       string          `json:"admin_id"`
	AdminUsername string          `json:"admin_username"`
	Action        string          `json:"action"`
	TargetType    string          `json:"target_type"`
	TargetID      string          `json:"target_id"`
	Reason        string          `json:"reason"`
	Metadata      json.RawMessage `json:"metadata"`
	CreatedAtMs   int64           `json:"created_at_ms"`
}

func (a *AuditLog) ToDTO() AuditLogDTO {
	meta := json.RawMessage(a.MetadataJSON)
	if len(meta) == 0 {
		meta = json.RawMessage(`{}`)
	}
	return AuditLogDTO{
		ID:            a.ID,
		AdminID:       a.AdminID,
		AdminUsername: a.AdminUsername,
		Action:        a.Action,
		TargetType:    a.TargetType,
		TargetID:      a.TargetID,
		Reason:        a.Reason,
		Metadata:      meta,
		CreatedAtMs:   a.CreatedAtMs,
	}
}

// WSFrame is the standard WebSocket message envelope.
type WSFrame struct {
	Type    string `json:"type"`
	Ts      int64  `json:"ts"`
	Payload any    `json:"payload"`
}

// CanonicalPair orders two user IDs so userLow < userHigh.
func CanonicalPair(a, b string) (string, string) {
	if a < b {
		return a, b
	}
	return b, a
}

// DirectKey returns the canonical unique direct conversation key for two user IDs.
func DirectKey(a, b string) string {
	low, high := CanonicalPair(a, b)
	return "dm:" + low + ":" + high
}
