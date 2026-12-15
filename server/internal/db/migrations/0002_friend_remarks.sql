-- 好友备注表（每人独立维护对好友的备注名）
CREATE TABLE IF NOT EXISTS friend_remarks (
    user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    friend_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    remark        TEXT NOT NULL DEFAULT '',
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (user_id, friend_id)
);
