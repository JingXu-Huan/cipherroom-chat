-- 1. 用户表
CREATE TABLE users (
    id              TEXT PRIMARY KEY,
    username        TEXT NOT NULL,
    username_lower  TEXT NOT NULL UNIQUE,
    display_name    TEXT NOT NULL,
    auth_salt       BLOB NOT NULL,
    password_hash   TEXT NOT NULL,
    system_role     TEXT NOT NULL DEFAULT 'user'   CHECK (system_role IN ('user', 'super_admin')),
    key_initialized INTEGER NOT NULL DEFAULT 0,
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'banned')),
    ban_reason      TEXT,
    banned_until_ms INTEGER,
    banned_by       TEXT REFERENCES users(id),
    created_at_ms   INTEGER NOT NULL,
    updated_at_ms   INTEGER NOT NULL
);

-- 2. 会话表（仅存 Token 哈希）
CREATE TABLE sessions (
    token_hash      BLOB PRIMARY KEY,
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ip              TEXT NOT NULL,
    user_agent      TEXT NOT NULL,
    expires_at_ms   INTEGER NOT NULL,
    created_at_ms   INTEGER NOT NULL,
    last_active_ms  INTEGER NOT NULL
);
CREATE INDEX idx_sessions_user_id ON sessions(user_id);
CREATE INDEX idx_sessions_expires ON sessions(expires_at_ms);

-- 3. 用户公钥包
CREATE TABLE user_keys (
    user_id           TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    identity_sign_pub BLOB NOT NULL,
    identity_dh_pub   BLOB NOT NULL,
    dh_pub_signature  BLOB NOT NULL,
    key_version       INTEGER NOT NULL DEFAULT 1,
    created_at_ms     INTEGER NOT NULL,
    updated_at_ms     INTEGER NOT NULL
);

-- 4. 用户加密私钥云端备份（服务端零明文）
CREATE TABLE user_key_backups (
    user_id         TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    encrypted_blob  BLOB NOT NULL,
    cipher_nonce    BLOB NOT NULL,
    kdf_alg         TEXT NOT NULL DEFAULT 'argon2id',
    kdf_salt        BLOB NOT NULL,
    kdf_params_json TEXT NOT NULL,
    key_version     INTEGER NOT NULL,
    updated_at_ms   INTEGER NOT NULL
);

-- 5. 好友申请表
CREATE TABLE friend_requests (
    id              TEXT PRIMARY KEY,
    from_user_id    TEXT NOT NULL REFERENCES users(id),
    to_user_id      TEXT NOT NULL REFERENCES users(id),
    note            TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'rejected', 'canceled')),
    created_at_ms   INTEGER NOT NULL,
    updated_at_ms   INTEGER NOT NULL,
    CHECK (from_user_id <> to_user_id)
);
CREATE INDEX idx_friend_req_to ON friend_requests(to_user_id, status);
CREATE INDEX idx_friend_req_from ON friend_requests(from_user_id, status);
CREATE UNIQUE INDEX idx_friend_req_pending_pair ON friend_requests(from_user_id, to_user_id) WHERE status = 'pending';

-- 6. 好友关系表（规范化存储：user_low < user_high）
CREATE TABLE friendships (
    user_low_id     TEXT NOT NULL REFERENCES users(id),
    user_high_id    TEXT NOT NULL REFERENCES users(id),
    created_at_ms   INTEGER NOT NULL,
    PRIMARY KEY (user_low_id, user_high_id),
    CHECK (user_low_id < user_high_id)
);
CREATE INDEX idx_friendships_high ON friendships(user_high_id);

-- 7. 统一会话表（单聊 & 群聊）
CREATE TABLE conversations (
    id              TEXT PRIMARY KEY,
    type            TEXT NOT NULL CHECK (type IN ('direct', 'group')),
    direct_key      TEXT UNIQUE,
    last_seq        INTEGER NOT NULL DEFAULT 0,
    created_at_ms   INTEGER NOT NULL,
    updated_at_ms   INTEGER NOT NULL
);

-- 8. 群组扩展表（与 conversations 1:1 共享主键）
CREATE TABLE groups (
    conversation_id    TEXT PRIMARY KEY REFERENCES conversations(id) ON DELETE CASCADE,
    name               TEXT NOT NULL,
    description        TEXT NOT NULL DEFAULT '',
    owner_id           TEXT NOT NULL REFERENCES users(id),
    join_policy        TEXT NOT NULL DEFAULT 'approval' CHECK (join_policy IN ('open', 'approval', 'invite_only')),
    max_members        INTEGER NOT NULL DEFAULT 200,
    current_key_epoch  INTEGER NOT NULL DEFAULT 0,
    needs_key_rotation INTEGER NOT NULL DEFAULT 1,
    status             TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'banned', 'disbanded')),
    ban_reason         TEXT,
    banned_at_ms       INTEGER,
    banned_by          TEXT REFERENCES users(id),
    created_at_ms      INTEGER NOT NULL,
    updated_at_ms      INTEGER NOT NULL
);

-- 9. 群组入群申请表
CREATE TABLE group_join_requests (
    id              TEXT PRIMARY KEY,
    group_id        TEXT NOT NULL REFERENCES groups(conversation_id) ON DELETE CASCADE,
    user_id         TEXT NOT NULL REFERENCES users(id),
    inviter_id      TEXT REFERENCES users(id),
    note            TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'rejected')),
    reviewed_by     TEXT REFERENCES users(id),
    created_at_ms   INTEGER NOT NULL,
    updated_at_ms   INTEGER NOT NULL
);
CREATE INDEX idx_grp_join_group_status ON group_join_requests(group_id, status);
CREATE UNIQUE INDEX idx_grp_join_pending ON group_join_requests(group_id, user_id) WHERE status = 'pending';

-- 10. 会话成员与已读游标表
CREATE TABLE conversation_members (
    conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    user_id         TEXT NOT NULL REFERENCES users(id),
    role            TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('owner', 'admin', 'member')),
    last_read_seq   INTEGER NOT NULL DEFAULT 0,
    last_read_at_ms INTEGER,
    joined_at_ms    INTEGER NOT NULL,
    PRIMARY KEY (conversation_id, user_id)
);
CREATE INDEX idx_conv_members_user ON conversation_members(user_id);

-- 11. 群密钥密封信封表（每成员 × 每纪元一条）
CREATE TABLE group_key_envelopes (
    group_id              TEXT NOT NULL REFERENCES groups(conversation_id) ON DELETE CASCADE,
    key_epoch             INTEGER NOT NULL,
    recipient_user_id     TEXT NOT NULL REFERENCES users(id),
    recipient_key_version INTEGER NOT NULL DEFAULT 1,
    sender_user_id        TEXT NOT NULL REFERENCES users(id),
    ephemeral_pub         BLOB NOT NULL,
    encrypted_group_key   BLOB NOT NULL,
    nonce                 BLOB NOT NULL,
    signature             BLOB NOT NULL,
    created_at_ms         INTEGER NOT NULL,
    PRIMARY KEY (group_id, key_epoch, recipient_user_id)
);
CREATE INDEX idx_gk_env_recipient ON group_key_envelopes(recipient_user_id, group_id, key_epoch);

-- 12. 端到端加密消息表（仅存密文，绝无明文）
CREATE TABLE messages (
    id              TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    seq             INTEGER NOT NULL,
    client_msg_id   TEXT NOT NULL,
    sender_id       TEXT NOT NULL REFERENCES users(id),
    msg_type        TEXT NOT NULL DEFAULT 'text' CHECK (msg_type IN ('text')),
    key_epoch       INTEGER NOT NULL DEFAULT 0,
    key_meta_json   TEXT,
    ciphertext      BLOB,
    nonce           BLOB,
    msg_salt        BLOB,
    status          TEXT NOT NULL DEFAULT 'normal' CHECK (status IN ('normal', 'recalled')),
    created_at_ms   INTEGER NOT NULL,
    recalled_at_ms  INTEGER,
    UNIQUE (conversation_id, seq),
    UNIQUE (conversation_id, sender_id, client_msg_id)
);
CREATE INDEX idx_messages_conv_seq ON messages(conversation_id, seq DESC);

-- 13. 会话控制事件日志表（支撑离线同步：撤回、已读、群变更、群封禁）
CREATE TABLE conversation_events (
    event_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    event_type      TEXT NOT NULL,
    payload_json    TEXT NOT NULL,
    created_at_ms   INTEGER NOT NULL
);
CREATE INDEX idx_conv_events_conv ON conversation_events(conversation_id, event_id);

-- 14. 超级管理员审计日志表
CREATE TABLE admin_audit_logs (
    id              TEXT PRIMARY KEY,
    admin_id        TEXT NOT NULL REFERENCES users(id),
    action          TEXT NOT NULL,
    target_type     TEXT NOT NULL CHECK (target_type IN ('user', 'group')),
    target_id       TEXT NOT NULL,
    reason          TEXT NOT NULL DEFAULT '',
    metadata_json   TEXT NOT NULL DEFAULT '{}',
    created_at_ms   INTEGER NOT NULL
);
CREATE INDEX idx_audit_created ON admin_audit_logs(created_at_ms DESC);
