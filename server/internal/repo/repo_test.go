package repo

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"chat-server/internal/db"
	"chat-server/internal/domain"
)

func setupTestRepo(t *testing.T) (*Repository, *db.Store) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() {
		_ = store.Close()
	})
	return New(store), store
}

func mustCreateUser(t *testing.T, r *Repository, id, username, role string, nowMs int64) *domain.User {
	t.Helper()
	u := &domain.User{
		ID:           id,
		Username:     username,
		DisplayName:  username + " Display",
		AuthSalt:     bytes.Repeat([]byte{0x11}, 16),
		PasswordHash: "$argon2id$v=19$m=65536,t=3,p=1$salt$hash",
		SystemRole:   role,
		Status:       domain.UserStatusActive,
		CreatedAtMs:  nowMs,
		UpdatedAtMs:  nowMs,
	}
	if err := r.CreateUser(context.Background(), u); err != nil {
		t.Fatalf("CreateUser(%s): %v", username, err)
	}
	return u
}

func TestUserAndSessionLifecycle(t *testing.T) {
	ctx := context.Background()
	r, _ := setupTestRepo(t)

	admin := mustCreateUser(t, r, "u-admin", "AdminUser", domain.RoleSuperAdmin, 1000)
	alice := mustCreateUser(t, r, "u-alice", "Alice", domain.RoleUser, 1001)
	_ = mustCreateUser(t, r, "u-bob", "Bob_100%", domain.RoleUser, 1002)

	// Duplicate case-insensitive username should fail with CodeDuplicateUsername.
	dupErr := r.CreateUser(ctx, &domain.User{
		ID:           "u-dup",
		Username:     "ALICE",
		DisplayName:  "Dup",
		AuthSalt:     bytes.Repeat([]byte{0x22}, 16),
		PasswordHash: "hash",
		CreatedAtMs:  1003,
		UpdatedAtMs:  1003,
	})
	appErr, ok := domain.AsAppError(dupErr)
	if !ok || appErr.Code != domain.CodeDuplicateUsername {
		t.Fatalf("expected DUPLICATE_USERNAME, got %v", dupErr)
	}

	got, err := r.GetUserByUsernameLower(ctx, "aLiCe")
	if err != nil || got.ID != alice.ID {
		t.Fatalf("GetUserByUsernameLower: got=%+v err=%v", got, err)
	}

	// Verify LIKE special characters (% / _) are escaped properly.
	list, total, err := r.ListUsers(ctx, "100%", "", 10, 0)
	if err != nil || total != 1 || len(list) != 1 || list[0].ID != "u-bob" {
		t.Fatalf("ListUsers escaped LIKE: total=%d len=%d err=%v", total, len(list), err)
	}

	adminsCount, err := r.CountActiveSuperAdmins(ctx)
	if err != nil || adminsCount != 1 {
		t.Fatalf("CountActiveSuperAdmins: got %d, err=%v", adminsCount, err)
	}

	if err := r.SetUserKeyInitialized(ctx, alice.ID, true, 1500); err != nil {
		t.Fatalf("SetUserKeyInitialized: %v", err)
	}
	got, _ = r.GetUserByID(ctx, alice.ID)
	if !got.KeyInitialized {
		t.Fatalf("expected KeyInitialized=true")
	}

	// Sessions CRUD
	tok1 := bytes.Repeat([]byte{0xAA}, 32)
	tok2 := bytes.Repeat([]byte{0xBB}, 32)
	if err := r.CreateSession(ctx, &domain.Session{
		TokenHash: tok1, UserID: alice.ID, IP: "127.0.0.1", UserAgent: "UA1",
		ExpiresAtMs: 5000, CreatedAtMs: 1000, LastActiveMs: 1000,
	}); err != nil {
		t.Fatalf("CreateSession tok1: %v", err)
	}
	if err := r.CreateSession(ctx, &domain.Session{
		TokenHash: tok2, UserID: alice.ID, IP: "127.0.0.1", UserAgent: "UA2",
		ExpiresAtMs: 2000, CreatedAtMs: 1000, LastActiveMs: 1000,
	}); err != nil {
		t.Fatalf("CreateSession tok2: %v", err)
	}

	if err := r.TouchSession(ctx, tok1, 3000, 9000); err != nil {
		t.Fatalf("TouchSession: %v", err)
	}
	sess, err := r.GetSessionByHash(ctx, tok1)
	if err != nil || sess.ExpiresAtMs != 9000 || sess.LastActiveMs != 3000 {
		t.Fatalf("GetSessionByHash after touch: %+v err=%v", sess, err)
	}

	expiredDeleted, err := r.DeleteExpiredSessions(ctx, 2500)
	if err != nil || expiredDeleted != 1 {
		t.Fatalf("DeleteExpiredSessions: deleted=%d err=%v", expiredDeleted, err)
	}

	// BanUserTx revokes remaining sessions and sets temporary ban.
	until := int64(6000)
	banned, err := r.BanUserTx(ctx, alice.ID, admin.ID, "spam", &until, 4000)
	if err != nil || banned.Status != domain.UserStatusBanned || banned.BannedUntilMs == nil || *banned.BannedUntilMs != 6000 {
		t.Fatalf("BanUserTx: %+v err=%v", banned, err)
	}
	if _, err := r.GetSessionByHash(ctx, tok1); err == nil {
		t.Fatalf("expected session tok1 to be revoked on ban")
	}

	bannedUsers, err := r.ListAllBannedUsers(ctx)
	if err != nil || len(bannedUsers) != 1 || bannedUsers[0].ID != alice.ID {
		t.Fatalf("ListAllBannedUsers: %+v err=%v", bannedUsers, err)
	}

	// Before expiry: ClearExpiredBan should NOT unban.
	cleared, err := r.ClearExpiredBan(ctx, alice.ID, 5999)
	if err != nil || cleared {
		t.Fatalf("ClearExpiredBan before expiry: cleared=%v err=%v", cleared, err)
	}
	// At/after expiry: ClearExpiredBan clears the ban.
	cleared, err = r.ClearExpiredBan(ctx, alice.ID, 6000)
	if err != nil || !cleared {
		t.Fatalf("ClearExpiredBan at expiry: cleared=%v err=%v", cleared, err)
	}
	got, _ = r.GetUserByID(ctx, alice.ID)
	if got.Status != domain.UserStatusActive || got.BanReason != nil || got.BannedUntilMs != nil {
		t.Fatalf("expected user active after expired ban cleared: %+v", got)
	}

	// UnbanUserTx
	_, err = r.BanUserTx(ctx, alice.ID, admin.ID, "test", nil, 7000)
	if err != nil {
		t.Fatalf("re-ban: %v", err)
	}
	unbanned, err := r.UnbanUserTx(ctx, alice.ID, 7100)
	if err != nil || unbanned.Status != domain.UserStatusActive {
		t.Fatalf("UnbanUserTx: %+v err=%v", unbanned, err)
	}
}

func TestKeysAndBackups(t *testing.T) {
	ctx := context.Background()
	r, _ := setupTestRepo(t)

	alice := mustCreateUser(t, r, "u-alice", "alice", domain.RoleUser, 1000)
	bob := mustCreateUser(t, r, "u-bob", "bob", domain.RoleUser, 1000)

	has, err := r.HasUserKeyBackup(ctx, alice.ID)
	if err != nil || has {
		t.Fatalf("expected HasUserKeyBackup=false before bootstrap, got %v err=%v", has, err)
	}

	key := &domain.UserKey{
		UserID:          alice.ID,
		IdentitySignPub: bytes.Repeat([]byte{0x01}, 32),
		IdentityDHPub:   bytes.Repeat([]byte{0x02}, 32),
		DHPubSignature:  bytes.Repeat([]byte{0x03}, 64),
		KeyVersion:      1,
		CreatedAtMs:     1100,
		UpdatedAtMs:     1100,
	}
	backup := &domain.UserKeyBackup{
		UserID:        alice.ID,
		EncryptedBlob: []byte("encrypted-priv-key-v1"),
		CipherNonce:   bytes.Repeat([]byte{0x04}, 12),
		KdfAlg:        "argon2id",
		KdfSalt:       bytes.Repeat([]byte{0x05}, 32),
		KdfParamsJSON: `{"m":65536,"t":3,"p":1}`,
		KeyVersion:    1,
		UpdatedAtMs:   1100,
	}
	if err := r.UpsertKeyAndBackupTx(ctx, key, backup, 1100); err != nil {
		t.Fatalf("UpsertKeyAndBackupTx: %v", err)
	}

	u, _ := r.GetUserByID(ctx, alice.ID)
	if !u.KeyInitialized {
		t.Fatalf("expected user.KeyInitialized=true after UpsertKeyAndBackupTx")
	}

	gotKey, err := r.GetUserKey(ctx, alice.ID)
	if err != nil || gotKey.KeyVersion != 1 || !bytes.Equal(gotKey.IdentityDHPub, key.IdentityDHPub) {
		t.Fatalf("GetUserKey mismatch: %+v err=%v", gotKey, err)
	}

	has, err = r.HasUserKeyBackup(ctx, alice.ID)
	if err != nil || !has {
		t.Fatalf("expected HasUserKeyBackup=true, got %v err=%v", has, err)
	}

	bundles, err := r.GetKeyBundlesByUserIDs(ctx, []string{alice.ID, bob.ID, alice.ID})
	if err != nil || len(bundles) != 1 || bundles[0].UserID != alice.ID || bundles[0].Username != "alice" {
		t.Fatalf("GetKeyBundlesByUserIDs: %+v err=%v", bundles, err)
	}

	// Update backup only (passphrase change).
	backup.EncryptedBlob = []byte("encrypted-priv-key-reencrypted")
	backup.UpdatedAtMs = 1200
	if err := r.UpdateKeyBackupOnlyTx(ctx, backup, 1200); err != nil {
		t.Fatalf("UpdateKeyBackupOnlyTx: %v", err)
	}
	gotBak, err := r.GetUserKeyBackup(ctx, alice.ID)
	if err != nil || string(gotBak.EncryptedBlob) != "encrypted-priv-key-reencrypted" {
		t.Fatalf("GetUserKeyBackup after update: %+v err=%v", gotBak, err)
	}
}

func TestFriendFlowAndDirectConversation(t *testing.T) {
	ctx := context.Background()
	r, _ := setupTestRepo(t)

	alice := mustCreateUser(t, r, "u-alice", "alice", domain.RoleUser, 1000)
	bob := mustCreateUser(t, r, "u-bob", "bob", domain.RoleUser, 1000)
	carol := mustCreateUser(t, r, "u-carol", "carol", domain.RoleUser, 1000)

	req, err := r.CreateFriendRequest(ctx, &domain.FriendRequest{
		FromUserID:  alice.ID,
		ToUserID:    bob.ID,
		Note:        "hi bob",
		CreatedAtMs: 1100,
		UpdatedAtMs: 1100,
	})
	if err != nil {
		t.Fatalf("CreateFriendRequest: %v", err)
	}
	if req.FromUsername != "alice" || req.ToUsername != "bob" || req.Status != domain.FriendReqPending {
		t.Fatalf("unexpected created friend request: %+v", req)
	}

	// Duplicate pending request must fail with 409 CONFLICT.
	_, dupErr := r.CreateFriendRequest(ctx, &domain.FriendRequest{
		FromUserID:  alice.ID,
		ToUserID:    bob.ID,
		CreatedAtMs: 1101,
		UpdatedAtMs: 1101,
	})
	if appErr, ok := domain.AsAppError(dupErr); !ok || appErr.Code != domain.CodeConflict {
		t.Fatalf("expected CONFLICT on duplicate pending friend request, got %v", dupErr)
	}

	// Sender cannot accept their own request.
	if _, _, err := r.RespondFriendRequestAcceptTx(ctx, req.ID, alice.ID, 1200); err == nil {
		t.Fatalf("expected forbidden when sender accepts own friend request")
	}

	// Recipient accepts -> creates friendship + direct conversation + 2 members.
	accepted, convID, err := r.RespondFriendRequestAcceptTx(ctx, req.ID, bob.ID, 1200)
	if err != nil {
		t.Fatalf("RespondFriendRequestAcceptTx: %v", err)
	}
	if accepted.Status != domain.FriendReqAccepted || convID == "" {
		t.Fatalf("unexpected accept result: req=%+v convID=%q", accepted, convID)
	}

	areFriends, err := r.AreFriends(ctx, bob.ID, alice.ID)
	if err != nil || !areFriends {
		t.Fatalf("expected AreFriends=true, got %v err=%v", areFriends, err)
	}

	friends, err := r.ListFriends(ctx, alice.ID)
	if err != nil || len(friends) != 1 || friends[0].UserID != bob.ID || friends[0].ConversationID != convID {
		t.Fatalf("ListFriends: %+v err=%v", friends, err)
	}

	// Delete friendship -> returns convID, preserves conversation for history, marks AreFriends=false.
	deletedConvID, err := r.DeleteFriendship(ctx, alice.ID, bob.ID)
	if err != nil || deletedConvID != convID {
		t.Fatalf("DeleteFriendship: convID=%q err=%v", deletedConvID, err)
	}
	areFriends, _ = r.AreFriends(ctx, alice.ID, bob.ID)
	if areFriends {
		t.Fatalf("expected AreFriends=false after delete")
	}

	// Re-adding friend reuses the exact same direct conversation ID idempotently.
	req2, err := r.CreateFriendRequest(ctx, &domain.FriendRequest{
		FromUserID:  bob.ID,
		ToUserID:    alice.ID,
		CreatedAtMs: 1300,
		UpdatedAtMs: 1300,
	})
	if err != nil {
		t.Fatalf("CreateFriendRequest 2: %v", err)
	}
	_, convID2, err := r.RespondFriendRequestAcceptTx(ctx, req2.ID, alice.ID, 1400)
	if err != nil || convID2 != convID {
		t.Fatalf("expected reused direct convID %q, got %q err=%v", convID, convID2, err)
	}

	// Reject flow
	req3, err := r.CreateFriendRequest(ctx, &domain.FriendRequest{
		FromUserID:  carol.ID,
		ToUserID:    alice.ID,
		CreatedAtMs: 1500,
		UpdatedAtMs: 1500,
	})
	if err != nil {
		t.Fatalf("CreateFriendRequest 3: %v", err)
	}
	in, out, err := r.ListFriendRequestsForUser(ctx, alice.ID)
	if err != nil || len(in) != 2 || len(out) != 1 {
		t.Fatalf("ListFriendRequestsForUser: in=%d out=%d err=%v", len(in), len(out), err)
	}
	rej, err := r.UpdateFriendRequestStatus(ctx, req3.ID, domain.FriendReqRejected, 1600)
	if err != nil || rej.Status != domain.FriendReqRejected {
		t.Fatalf("UpdateFriendRequestStatus: %+v err=%v", rej, err)
	}
}

func TestMessagesIdempotencySeqAndRecallWindow(t *testing.T) {
	ctx := context.Background()
	r, store := setupTestRepo(t)

	alice := mustCreateUser(t, r, "u-alice", "alice", domain.RoleUser, 1000)
	bob := mustCreateUser(t, r, "u-bob", "bob", domain.RoleUser, 1000)

	fr, err := r.CreateFriendRequest(ctx, &domain.FriendRequest{
		FromUserID: alice.ID, ToUserID: bob.ID, CreatedAtMs: 1100, UpdatedAtMs: 1100,
	})
	if err != nil {
		t.Fatalf("CreateFriendRequest: %v", err)
	}
	_, convID, err := r.RespondFriendRequestAcceptTx(ctx, fr.ID, bob.ID, 1200)
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}

	keyMeta := `{"sender_key_version":1,"peer_key_version":1}`
	baseTime := int64(1_700_000_000_000)

	m1, dedup, err := r.InsertMessageTx(ctx, &domain.Message{
		ConversationID: convID,
		ClientMsgID:    "cmsg-1",
		SenderID:       alice.ID,
		MsgType:        domain.MsgTypeText,
		KeyMetaJSON:    &keyMeta,
		Ciphertext:     []byte("ciphertext-1"),
		Nonce:          bytes.Repeat([]byte{0x10}, 12),
		MsgSalt:        bytes.Repeat([]byte{0x20}, 32),
		CreatedAtMs:    baseTime,
	})
	if err != nil || dedup || m1.Seq != 1 {
		t.Fatalf("InsertMessageTx m1: m=%+v dedup=%v err=%v", m1, dedup, err)
	}

	// Duplicate (conversation_id, sender_id, client_msg_id) must NOT increment seq.
	m1Dup, dedup, err := r.InsertMessageTx(ctx, &domain.Message{
		ConversationID: convID,
		ClientMsgID:    "cmsg-1",
		SenderID:       alice.ID,
		MsgType:        domain.MsgTypeText,
		KeyMetaJSON:    &keyMeta,
		Ciphertext:     []byte("ciphertext-1"),
		Nonce:          bytes.Repeat([]byte{0x10}, 12),
		MsgSalt:        bytes.Repeat([]byte{0x20}, 32),
		CreatedAtMs:    baseTime + 100,
	})
	if err != nil || !dedup || m1Dup.ID != m1.ID || m1Dup.Seq != 1 {
		t.Fatalf("expected deduplicated m1: got=%+v dedup=%v err=%v", m1Dup, dedup, err)
	}

	m2, dedup, err := r.InsertMessageTx(ctx, &domain.Message{
		ConversationID: convID,
		ClientMsgID:    "cmsg-2",
		SenderID:       alice.ID,
		MsgType:        domain.MsgTypeText,
		KeyMetaJSON:    &keyMeta,
		Ciphertext:     []byte("ciphertext-2"),
		Nonce:          bytes.Repeat([]byte{0x11}, 12),
		MsgSalt:        bytes.Repeat([]byte{0x21}, 32),
		CreatedAtMs:    baseTime + 1000,
	})
	if err != nil || dedup || m2.Seq != 2 {
		t.Fatalf("expected m2.Seq=2 (no gap after idempotent retry), got seq=%d err=%v", m2.Seq, err)
	}

	m3, _, err := r.InsertMessageTx(ctx, &domain.Message{
		ConversationID: convID,
		ClientMsgID:    "cmsg-3",
		SenderID:       bob.ID,
		MsgType:        domain.MsgTypeText,
		KeyMetaJSON:    &keyMeta,
		Ciphertext:     []byte("ciphertext-3"),
		Nonce:          bytes.Repeat([]byte{0x12}, 12),
		MsgSalt:        bytes.Repeat([]byte{0x22}, 32),
		CreatedAtMs:    baseTime + 2000,
	})
	if err != nil || m3.Seq != 3 {
		t.Fatalf("expected m3.Seq=3, got %+v err=%v", m3, err)
	}

	// Pagination tests: default latest (limit=2 -> seq 2, 3 ASC, hasMore=true).
	page, hasMore, err := r.ListMessages(ctx, convID, 0, 0, 2)
	if err != nil || !hasMore || len(page) != 2 || page[0].Seq != 2 || page[1].Seq != 3 {
		t.Fatalf("ListMessages latest: hasMore=%v len=%d err=%v", hasMore, len(page), err)
	}
	older, hasMore, err := r.ListMessages(ctx, convID, 2, 0, 2)
	if err != nil || hasMore || len(older) != 1 || older[0].Seq != 1 {
		t.Fatalf("ListMessages beforeSeq=2: hasMore=%v len=%d err=%v", hasMore, len(older), err)
	}
	newer, hasMore, err := r.ListMessages(ctx, convID, 0, 1, 10)
	if err != nil || hasMore || len(newer) != 2 || newer[0].Seq != 2 || newer[1].Seq != 3 {
		t.Fatalf("ListMessages afterSeq=1: hasMore=%v len=%d err=%v", hasMore, len(newer), err)
	}

	// Conversation summaries for Alice: Alice read up to seq 2 (own msg), Bob sent seq 3 -> unread_count = 1.
	summaries, err := r.ListConversationSummariesForUser(ctx, alice.ID)
	if err != nil || len(summaries) != 1 {
		t.Fatalf("ListConversationSummariesForUser: len=%d err=%v", len(summaries), err)
	}
	sum := summaries[0]
	if sum.UnreadCount != 1 || sum.MyLastReadSeq != 2 || sum.LastSeq != 3 || sum.Peer == nil || !sum.Peer.IsFriend || sum.LastMessage == nil || sum.LastMessage.Seq != 3 {
		t.Fatalf("unexpected conversation summary: %+v peer=%+v last=%+v", sum, sum.Peer, sum.LastMessage)
	}

	// Recall tests:
	// 1. Non-sender rejected with FORBIDDEN.
	if _, _, _, err := r.RecallMessageTx(ctx, convID, m1.ID, bob.ID, baseTime+5000, domain.RecallWindowMs); err == nil {
		t.Fatalf("expected non-sender recall to fail")
	}

	// 2. 121s after created_at_ms -> RECALL_WINDOW_EXPIRED (422) and ciphertext preserved!
	_, _, _, err = r.RecallMessageTx(ctx, convID, m1.ID, alice.ID, m1.CreatedAtMs+121_000, domain.RecallWindowMs)
	appErr, ok := domain.AsAppError(err)
	if !ok || appErr.Code != domain.CodeRecallWindowExpired || appErr.Status != 422 {
		t.Fatalf("expected 422 RECALL_WINDOW_EXPIRED at 121s, got %v", err)
	}
	stillThere, _ := r.GetMessageByID(ctx, convID, m1.ID)
	if stillThere.Status != domain.MsgStatusNormal || string(stillThere.Ciphertext) != "ciphertext-1" {
		t.Fatalf("ciphertext should remain intact after expired recall attempt")
	}

	// 3. 119s after created_at_ms -> succeeds and physically NULLs ciphertext/nonce/msg_salt/key_meta_json.
	recalled, evID, alreadyRecalled, err := r.RecallMessageTx(ctx, convID, m1.ID, alice.ID, m1.CreatedAtMs+119_000, domain.RecallWindowMs)
	if err != nil || alreadyRecalled || evID <= 0 || recalled.Status != domain.MsgStatusRecalled {
		t.Fatalf("RecallMessageTx at 119s: msg=%+v evID=%d already=%v err=%v", recalled, evID, alreadyRecalled, err)
	}

	// Verify physical NULLs directly in SQLite.
	var ctNull, nonceNull, saltNull, metaNull int
	if err := store.Read.QueryRowContext(ctx, `
		SELECT ciphertext IS NULL, nonce IS NULL, msg_salt IS NULL, key_meta_json IS NULL
		FROM messages WHERE id = ?`, m1.ID).Scan(&ctNull, &nonceNull, &saltNull, &metaNull); err != nil {
		t.Fatalf("verify physical null in sqlite: %v", err)
	}
	if ctNull != 1 || nonceNull != 1 || saltNull != 1 || metaNull != 1 {
		t.Fatalf("expected physical NULL wipe on recall, got ct=%d nonce=%d salt=%d meta=%d", ctNull, nonceNull, saltNull, metaNull)
	}

	// 4. Exact 120s boundary on m2 -> succeeds.
	_, evID2, already2, err := r.RecallMessageTx(ctx, convID, m2.ID, alice.ID, m2.CreatedAtMs+120_000, domain.RecallWindowMs)
	if err != nil || already2 || evID2 <= 0 {
		t.Fatalf("RecallMessageTx at exact 120s boundary should succeed: evID=%d already=%v err=%v", evID2, already2, err)
	}

	// 5. Idempotent recall on already-recalled message.
	recalledAgain, evIDAgain, alreadyAgain, err := r.RecallMessageTx(ctx, convID, m1.ID, alice.ID, m1.CreatedAtMs+500_000, domain.RecallWindowMs)
	if err != nil || !alreadyAgain || evIDAgain != 0 || recalledAgain.Status != domain.MsgStatusRecalled {
		t.Fatalf("expected idempotent recall, got msg=%+v ev=%d already=%v err=%v", recalledAgain, evIDAgain, alreadyAgain, err)
	}
}

func TestReadCursorMonotonicityAndSyncIsolation(t *testing.T) {
	ctx := context.Background()
	r, _ := setupTestRepo(t)

	alice := mustCreateUser(t, r, "u-alice", "alice", domain.RoleUser, 1000)
	bob := mustCreateUser(t, r, "u-bob", "bob", domain.RoleUser, 1000)
	carol := mustCreateUser(t, r, "u-carol", "carol", domain.RoleUser, 1000)
	outsider := mustCreateUser(t, r, "u-outsider", "outsider", domain.RoleUser, 1000)

	conv := &domain.Conversation{ID: "grp-read", CreatedAtMs: 1000, UpdatedAtMs: 1000}
	grp := &domain.Group{
		ConversationID:   "grp-read",
		Name:             "Readers Group",
		OwnerID:          alice.ID,
		JoinPolicy:       domain.GroupPolicyOpen,
		MaxMembers:       10,
		NeedsKeyRotation: false,
		Status:           domain.GroupStatusActive,
		CreatedAtMs:      1000,
		UpdatedAtMs:      1000,
	}
	if _, err := r.CreateGroupTx(ctx, conv, grp, []string{bob.ID, carol.ID}); err != nil {
		t.Fatalf("CreateGroupTx: %v", err)
	}

	// Alice sends 3 messages.
	var msgs []*domain.Message
	for i := 1; i <= 3; i++ {
		m, _, err := r.InsertMessageTx(ctx, &domain.Message{
			ConversationID: conv.ID,
			ClientMsgID:    fmt.Sprintf("gm-%d", i),
			SenderID:       alice.ID,
			MsgType:        domain.MsgTypeText,
			KeyEpoch:       1,
			Ciphertext:     []byte("ct"),
			Nonce:          bytes.Repeat([]byte{0x01}, 12),
			MsgSalt:        bytes.Repeat([]byte{0x02}, 32),
			CreatedAtMs:    int64(2000 + i),
		})
		if err != nil {
			t.Fatalf("InsertMessageTx %d: %v", i, err)
		}
		msgs = append(msgs, m)
	}

	// Exceeding last_seq (4 > 3) must fail with INVALID_ARGUMENT.
	if _, _, _, err := r.UpdateReadCursorTx(ctx, conv.ID, bob.ID, 4, 3000); err == nil {
		t.Fatalf("expected error when reqLastReadSeq > conversations.last_seq")
	}

	// Bob advances read cursor to 2.
	updated, newSeq, evID, err := r.UpdateReadCursorTx(ctx, conv.ID, bob.ID, 2, 3000)
	if err != nil || !updated || newSeq != 2 || evID <= 0 {
		t.Fatalf("UpdateReadCursorTx 0->2: updated=%v newSeq=%d evID=%d err=%v", updated, newSeq, evID, err)
	}

	// Regressing 2->1 and repeating 2->2 must be monotonic no-ops without emitting events.
	updated, newSeq, evID2, err := r.UpdateReadCursorTx(ctx, conv.ID, bob.ID, 1, 3100)
	if err != nil || updated || newSeq != 2 || evID2 != 0 {
		t.Fatalf("UpdateReadCursorTx 2->1 should not regress: updated=%v newSeq=%d evID=%d err=%v", updated, newSeq, evID2, err)
	}
	updated, newSeq, evID3, err := r.UpdateReadCursorTx(ctx, conv.ID, bob.ID, 2, 3200)
	if err != nil || updated || newSeq != 2 || evID3 != 0 {
		t.Fatalf("UpdateReadCursorTx 2->2 should be no-op: updated=%v newSeq=%d evID=%d err=%v", updated, newSeq, evID3, err)
	}

	// Check GetMessageReaders for msg seq=2: Bob read (>=2), Carol unread (0), Alice (sender) excluded.
	readers, err := r.GetMessageReaders(ctx, conv.ID, msgs[1].ID)
	if err != nil {
		t.Fatalf("GetMessageReaders: %v", err)
	}
	if len(readers.ReadMembers) != 1 || readers.ReadMembers[0].UserID != bob.ID {
		t.Fatalf("expected only bob in ReadMembers, got %+v", readers.ReadMembers)
	}
	if len(readers.UnreadMembers) != 1 || readers.UnreadMembers[0].UserID != carol.ID {
		t.Fatalf("expected only carol in UnreadMembers, got %+v", readers.UnreadMembers)
	}

	// Sync isolation: Alice sees events; outsider sees zero events!
	aliceEvents, hasMore, err := r.ListSyncEventsForUser(ctx, alice.ID, 0, 50)
	if err != nil || hasMore || len(aliceEvents) != 2 { // group.updated + read.receipt
		t.Fatalf("ListSyncEventsForUser(alice): len=%d hasMore=%v err=%v", len(aliceEvents), hasMore, err)
	}
	latestAlice, err := r.GetLatestEventIDForUser(ctx, alice.ID)
	if err != nil || latestAlice != evID {
		t.Fatalf("GetLatestEventIDForUser(alice): got %d want %d err=%v", latestAlice, evID, err)
	}

	outsiderEvents, _, err := r.ListSyncEventsForUser(ctx, outsider.ID, 0, 50)
	if err != nil || len(outsiderEvents) != 0 {
		t.Fatalf("outsider must not receive events from groups they are not in: %+v err=%v", outsiderEvents, err)
	}
	latestOutsider, err := r.GetLatestEventIDForUser(ctx, outsider.ID)
	if err != nil || latestOutsider != 0 {
		t.Fatalf("expected outsider latest event id = 0, got %d err=%v", latestOutsider, err)
	}
}

func makeEnvelopesForMembers(memberIDs []string) []domain.GroupKeyEnvelope {
	out := make([]domain.GroupKeyEnvelope, 0, len(memberIDs))
	for _, uid := range memberIDs {
		out = append(out, domain.GroupKeyEnvelope{
			RecipientUserID:     uid,
			RecipientKeyVersion: 2,
			EphemeralPub:        bytes.Repeat([]byte{0x31}, 32),
			EncryptedGroupKey:   bytes.Repeat([]byte{0x32}, 48),
			Nonce:               bytes.Repeat([]byte{0x33}, 12),
			Signature:           bytes.Repeat([]byte{0x34}, 64),
		})
	}
	return out
}

func TestGroupLifecycleAndKeyRotationOptimisticLock(t *testing.T) {
	ctx := context.Background()
	r, _ := setupTestRepo(t)

	alice := mustCreateUser(t, r, "u-alice", "alice", domain.RoleUser, 1000)
	bob := mustCreateUser(t, r, "u-bob", "bob", domain.RoleUser, 1000)
	carol := mustCreateUser(t, r, "u-carol", "carol", domain.RoleUser, 1000)
	dave := mustCreateUser(t, r, "u-dave", "dave", domain.RoleUser, 1000)

	conv := &domain.Conversation{ID: "grp-e2ee", CreatedAtMs: 1000, UpdatedAtMs: 1000}
	grp := &domain.Group{
		ConversationID:   "grp-e2ee",
		Name:             "Crypto Squad",
		Description:      "Initial",
		OwnerID:          alice.ID,
		JoinPolicy:       domain.GroupPolicyApproval,
		MaxMembers:       3,
		CurrentKeyEpoch:  0,
		NeedsKeyRotation: true,
		Status:           domain.GroupStatusActive,
		CreatedAtMs:      1000,
		UpdatedAtMs:      1000,
	}
	if _, err := r.CreateGroupTx(ctx, conv, grp, []string{bob.ID}); err != nil {
		t.Fatalf("CreateGroupTx: %v", err)
	}

	// Update group info & role.
	if _, err := r.UpdateGroupInfo(ctx, grp.ConversationID, "Crypto Squad v2", "Updated", domain.GroupPolicyApproval, 1100); err != nil {
		t.Fatalf("UpdateGroupInfo: %v", err)
	}
	if _, err := r.UpdateMemberRole(ctx, grp.ConversationID, bob.ID, domain.MemberRoleAdmin, 1150); err != nil {
		t.Fatalf("UpdateMemberRole: %v", err)
	}

	// Key rotation validation:
	// 1. Missing member (only alice, missing bob) -> CONFLICT
	_, _, err := r.RotateGroupKeysTx(ctx, grp.ConversationID, 0, alice.ID, makeEnvelopesForMembers([]string{alice.ID}), 1200)
	if appErr, ok := domain.AsAppError(err); !ok || appErr.Code != domain.CodeConflict {
		t.Fatalf("expected CONFLICT when missing a member, got %v", err)
	}

	// 2. Non-member included (carol is not in group) -> CONFLICT
	_, _, err = r.RotateGroupKeysTx(ctx, grp.ConversationID, 0, alice.ID, makeEnvelopesForMembers([]string{alice.ID, bob.ID, carol.ID}), 1200)
	if appErr, ok := domain.AsAppError(err); !ok || appErr.Code != domain.CodeConflict {
		t.Fatalf("expected CONFLICT when including non-member, got %v", err)
	}

	// 3. Wrong expectedEpoch -> CONFLICT
	_, _, err = r.RotateGroupKeysTx(ctx, grp.ConversationID, 1, alice.ID, makeEnvelopesForMembers([]string{alice.ID, bob.ID}), 1200)
	if appErr, ok := domain.AsAppError(err); !ok || appErr.Code != domain.CodeConflict {
		t.Fatalf("expected CONFLICT on wrong expectedEpoch, got %v", err)
	}

	// 4. Valid initial epoch 0 -> 1.
	newEpoch, evID, err := r.RotateGroupKeysTx(ctx, grp.ConversationID, 0, alice.ID, makeEnvelopesForMembers([]string{alice.ID, bob.ID}), 1250)
	if err != nil || newEpoch != 1 || evID <= 0 {
		t.Fatalf("RotateGroupKeysTx 0->1: epoch=%d evID=%d err=%v", newEpoch, evID, err)
	}
	gState, _ := r.GetGroupByID(ctx, grp.ConversationID)
	if gState.CurrentKeyEpoch != 1 || gState.NeedsKeyRotation {
		t.Fatalf("expected epoch=1 needs_key_rotation=false, got %+v", gState)
	}

	// 5. Concurrent rotation race from epoch 1 -> 2: exactly 1 succeeds, 9 get CONFLICT.
	var (
		wg        sync.WaitGroup
		succeeded int32
		conflicts int32
	)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ep, _, rotErr := r.RotateGroupKeysTx(ctx, grp.ConversationID, 1, alice.ID, makeEnvelopesForMembers([]string{alice.ID, bob.ID}), 1300)
			if rotErr == nil && ep == 2 {
				atomic.AddInt32(&succeeded, 1)
				return
			}
			if ae, ok := domain.AsAppError(rotErr); ok && ae.Code == domain.CodeConflict {
				atomic.AddInt32(&conflicts, 1)
				return
			}
			t.Errorf("unexpected concurrent rotation error: %v", rotErr)
		}()
	}
	wg.Wait()
	if succeeded != 1 || conflicts != 9 {
		t.Fatalf("expected 1 success and 9 conflicts, got succeeded=%d conflicts=%d", succeeded, conflicts)
	}

	// Verify envelopes retrieval & recipient_key_version.
	bobEnvs, err := r.ListGroupKeyEnvelopesForUser(ctx, grp.ConversationID, bob.ID, 0)
	if err != nil || len(bobEnvs) != 2 || bobEnvs[0].KeyEpoch != 1 || bobEnvs[1].KeyEpoch != 2 || bobEnvs[0].RecipientKeyVersion != 2 {
		t.Fatalf("ListGroupKeyEnvelopesForUser: %+v err=%v", bobEnvs, err)
	}

	// Join request -> approve adds carol (now 3/3 members), sets needs_key_rotation=true.
	jReq, err := r.CreateGroupJoinRequest(ctx, &domain.GroupJoinRequest{
		GroupID: grp.ConversationID, UserID: carol.ID, Note: "let me in", CreatedAtMs: 1400, UpdatedAtMs: 1400,
	})
	if err != nil {
		t.Fatalf("CreateGroupJoinRequest: %v", err)
	}
	pending, err := r.ListPendingGroupJoinRequests(ctx, grp.ConversationID)
	if err != nil || len(pending) != 1 || pending[0].ID != jReq.ID {
		t.Fatalf("ListPendingGroupJoinRequests: %+v err=%v", pending, err)
	}
	reviewed, _, err := r.ReviewGroupJoinRequestTx(ctx, jReq.ID, grp.ConversationID, alice.ID, "accept", 1500)
	if err != nil || reviewed.Status != domain.GroupReqAccepted {
		t.Fatalf("ReviewGroupJoinRequestTx: %+v err=%v", reviewed, err)
	}
	gState, _ = r.GetGroupByID(ctx, grp.ConversationID)
	if !gState.NeedsKeyRotation {
		t.Fatalf("expected needs_key_rotation=true after accepting new member")
	}

	// Adding dave exceeds max_members=3 -> CONFLICT.
	if _, _, err := r.AddGroupMembersTx(ctx, grp.ConversationID, []string{dave.ID}, 1600); err == nil {
		t.Fatalf("expected AddGroupMembersTx to fail when exceeding max_members")
	}

	// Remove carol -> drops to 2 members and sets needs_key_rotation=true.
	if _, err := r.RemoveGroupMemberTx(ctx, grp.ConversationID, carol.ID, "kicked", 1700); err != nil {
		t.Fatalf("RemoveGroupMemberTx: %v", err)
	}
	isMem, _ := r.IsConversationMember(ctx, grp.ConversationID, carol.ID)
	if isMem {
		t.Fatalf("expected carol removed from group")
	}

	// Transfer owner alice -> bob.
	if _, err := r.TransferGroupOwnerTx(ctx, grp.ConversationID, alice.ID, bob.ID, 1800); err != nil {
		t.Fatalf("TransferGroupOwnerTx: %v", err)
	}
	detail, err := r.GetGroupDetail(ctx, grp.ConversationID)
	if err != nil || detail.OwnerID != bob.ID || len(detail.Members) != 2 {
		t.Fatalf("GetGroupDetail after transfer: %+v err=%v", detail, err)
	}

	// Disband group.
	disbandEv, memIDs, err := r.DisbandGroupTx(ctx, grp.ConversationID, 1900)
	if err != nil || disbandEv <= 0 || len(memIDs) != 2 {
		t.Fatalf("DisbandGroupTx: ev=%d mems=%v err=%v", disbandEv, memIDs, err)
	}
	gState, _ = r.GetGroupByID(ctx, grp.ConversationID)
	if gState.Status != domain.GroupStatusDisbanded {
		t.Fatalf("expected group status=disbanded, got %q", gState.Status)
	}
}

func TestAdminBanUnbanAndAuditLogs(t *testing.T) {
	ctx := context.Background()
	r, _ := setupTestRepo(t)

	admin := mustCreateUser(t, r, "u-admin", "superadmin", domain.RoleSuperAdmin, 1000)
	alice := mustCreateUser(t, r, "u-alice", "alice", domain.RoleUser, 1001)
	bob := mustCreateUser(t, r, "u-bob", "bob", domain.RoleUser, 1002)

	// Give alice an active session.
	tok := bytes.Repeat([]byte{0xCC}, 32)
	if err := r.CreateSession(ctx, &domain.Session{
		TokenHash: tok, UserID: alice.ID, IP: "10.0.0.1", UserAgent: "Chrome",
		ExpiresAtMs: 99999, CreatedAtMs: 1000, LastActiveMs: 1000,
	}); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	// Create a group owned by bob with alice as member.
	conv := &domain.Conversation{ID: "grp-admin", CreatedAtMs: 1005, UpdatedAtMs: 1005}
	grp := &domain.Group{
		ConversationID: "grp-admin", Name: "Ops Group", OwnerID: bob.ID,
		JoinPolicy: domain.GroupPolicyOpen, MaxMembers: 50,
		CreatedAtMs: 1005, UpdatedAtMs: 1005,
	}
	if _, err := r.CreateGroupTx(ctx, conv, grp, []string{alice.ID}); err != nil {
		t.Fatalf("CreateGroupTx: %v", err)
	}

	// 1. Ban user with audit.
	until := int64(50000)
	bannedUser, err := r.BanUserWithAuditTx(ctx, alice.ID, admin.ID, "violation", &until, 2000)
	if err != nil || bannedUser.Status != domain.UserStatusBanned {
		t.Fatalf("BanUserWithAuditTx: %+v err=%v", bannedUser, err)
	}
	if _, err := r.GetSessionByHash(ctx, tok); err == nil {
		t.Fatalf("expected alice session deleted on BanUserWithAuditTx")
	}

	// 2. Unban user with audit.
	unbannedUser, err := r.UnbanUserWithAuditTx(ctx, alice.ID, admin.ID, "appealed", 2100)
	if err != nil || unbannedUser.Status != domain.UserStatusActive {
		t.Fatalf("UnbanUserWithAuditTx: %+v err=%v", unbannedUser, err)
	}

	// 3. Ban group with audit.
	bannedGrp, banEvID, memberIDs, err := r.BanGroupWithAuditTx(ctx, grp.ConversationID, admin.ID, "policy breach", 2200)
	if err != nil || bannedGrp.Status != domain.GroupStatusBanned || banEvID <= 0 || len(memberIDs) != 2 {
		t.Fatalf("BanGroupWithAuditTx: grp=%+v ev=%d mems=%v err=%v", bannedGrp, banEvID, memberIDs, err)
	}
	bannedGroups, err := r.ListAllBannedGroups(ctx)
	if err != nil || len(bannedGroups) != 1 || bannedGroups[0].ConversationID != grp.ConversationID {
		t.Fatalf("ListAllBannedGroups: %+v err=%v", bannedGroups, err)
	}
	adminGroups, totalGroups, err := r.ListAdminGroups(ctx, "ops", domain.GroupStatusBanned, 10, 0)
	if err != nil || totalGroups != 1 || len(adminGroups) != 1 || adminGroups[0].OwnerUsername != "bob" || adminGroups[0].MemberCount != 2 {
		t.Fatalf("ListAdminGroups: total=%d groups=%+v err=%v", totalGroups, adminGroups, err)
	}

	// 4. Unban group with audit.
	unbannedGrp, unbanEvID, memberIDs2, err := r.UnbanGroupWithAuditTx(ctx, grp.ConversationID, admin.ID, "resolved", 2300)
	if err != nil || unbannedGrp.Status != domain.GroupStatusActive || unbanEvID <= banEvID || len(memberIDs2) != 2 {
		t.Fatalf("UnbanGroupWithAuditTx: grp=%+v ev=%d mems=%v err=%v", unbannedGrp, unbanEvID, memberIDs2, err)
	}

	// 5. Verify all 4 audit logs recorded with admin username in reverse chronological order.
	logs, totalLogs, err := r.ListAuditLogs(ctx, 20, 0)
	if err != nil || totalLogs != 4 || len(logs) != 4 {
		t.Fatalf("ListAuditLogs: total=%d len=%d err=%v", totalLogs, len(logs), err)
	}
	expectedActions := []string{"unban_group", "ban_group", "unban_user", "ban_user"}
	for i, want := range expectedActions {
		if logs[i].Action != want || logs[i].AdminUsername != "superadmin" {
			t.Fatalf("audit log[%d]: got action=%q admin=%q, want action=%q admin=superadmin", i, logs[i].Action, logs[i].AdminUsername, want)
		}
	}
}

func TestConcurrentRepoMessageWritesAndReads(t *testing.T) {
	ctx := context.Background()
	r, _ := setupTestRepo(t)

	alice := mustCreateUser(t, r, "u-alice", "alice", domain.RoleUser, 1000)
	bob := mustCreateUser(t, r, "u-bob", "bob", domain.RoleUser, 1000)

	conv := &domain.Conversation{ID: "grp-stress", CreatedAtMs: 1000, UpdatedAtMs: 1000}
	grp := &domain.Group{
		ConversationID: "grp-stress", Name: "Stress", OwnerID: alice.ID,
		JoinPolicy: domain.GroupPolicyOpen, MaxMembers: 10,
		CreatedAtMs: 1000, UpdatedAtMs: 1000,
	}
	if _, err := r.CreateGroupTx(ctx, conv, grp, []string{bob.ID}); err != nil {
		t.Fatalf("CreateGroupTx: %v", err)
	}

	const (
		writers       = 20
		msgsPerWriter = 10
		readers       = 10
	)
	var (
		writeWG sync.WaitGroup
		readWG  sync.WaitGroup
		stopCh  = make(chan struct{})
		errCh   = make(chan error, writers*msgsPerWriter+readers*10)
	)

	for i := 0; i < readers; i++ {
		readWG.Add(1)
		go func(id int) {
			defer readWG.Done()
			for {
				select {
				case <-stopCh:
					return
				default:
					if _, _, err := r.ListMessages(ctx, conv.ID, 0, 0, 20); err != nil {
						errCh <- fmt.Errorf("reader %d ListMessages: %w", id, err)
						return
					}
					if _, err := r.ListConversationSummariesForUser(ctx, bob.ID); err != nil {
						errCh <- fmt.Errorf("reader %d ListConversationSummariesForUser: %w", id, err)
						return
					}
				}
			}
		}(i)
	}

	for w := 0; w < writers; w++ {
		writeWG.Add(1)
		go func(workerID int) {
			defer writeWG.Done()
			for j := 0; j < msgsPerWriter; j++ {
				_, _, err := r.InsertMessageTx(ctx, &domain.Message{
					ConversationID: conv.ID,
					ClientMsgID:    fmt.Sprintf("w%d-m%d", workerID, j),
					SenderID:       alice.ID,
					MsgType:        domain.MsgTypeText,
					KeyEpoch:       1,
					Ciphertext:     []byte("encrypted-payload"),
					Nonce:          bytes.Repeat([]byte{0xAA}, 12),
					MsgSalt:        bytes.Repeat([]byte{0xBB}, 32),
					CreatedAtMs:    int64(5000 + workerID*100 + j),
				})
				if err != nil {
					errCh <- fmt.Errorf("writer %d iter %d: %w", workerID, j, err)
				}
			}
		}(w)
	}

	writeWG.Wait()
	close(stopCh)
	readWG.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent repo error: %v", err)
	}

	c, err := r.GetConversationByID(ctx, conv.ID)
	if err != nil || c.LastSeq != writers*msgsPerWriter {
		t.Fatalf("expected final last_seq=%d, got %+v err=%v", writers*msgsPerWriter, c, err)
	}
}
