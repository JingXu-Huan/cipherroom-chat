package db

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestOpenWALAndMigrationsIdempotent(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "nested dir with spaces", "chat.db")

	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open(%q) failed: %v", dbPath, err)
	}

	var journalMode string
	if err := store.Write.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatalf("query journal_mode: %v", err)
	}
	if strings.ToLower(journalMode) != "wal" {
		t.Fatalf("expected journal_mode=wal, got %q", journalMode)
	}

	var foreignKeys int
	if err := store.Write.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
		t.Fatalf("query foreign_keys: %v", err)
	}
	if foreignKeys != 1 {
		t.Fatalf("expected foreign_keys=1, got %d", foreignKeys)
	}

	var synchronous int
	if err := store.Write.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&synchronous); err != nil {
		t.Fatalf("query synchronous: %v", err)
	}
	if synchronous != 1 {
		t.Fatalf("expected synchronous=1 (NORMAL), got %d", synchronous)
	}

	// Verify Read pool enforces query_only = ON.
	var queryOnly int
	if err := store.Read.QueryRowContext(ctx, "PRAGMA query_only").Scan(&queryOnly); err != nil {
		t.Fatalf("query read query_only: %v", err)
	}
	if queryOnly != 1 {
		t.Fatalf("expected read pool query_only=1, got %d", queryOnly)
	}
	if _, err := store.Read.ExecContext(ctx, `INSERT INTO conversations (id, type, last_seq, created_at_ms, updated_at_ms) VALUES ('ro-test', 'group', 0, 1, 1)`); err == nil {
		t.Fatalf("expected write via Read pool to fail under query_only=ON")
	}

	// Verify all 14 domain tables plus schema_migrations exist.
	expectedTables := []string{
		"users",
		"sessions",
		"user_keys",
		"user_key_backups",
		"friend_requests",
		"friendships",
		"conversations",
		"groups",
		"group_join_requests",
		"conversation_members",
		"group_key_envelopes",
		"messages",
		"conversation_events",
		"admin_audit_logs",
		"schema_migrations",
	}
	for _, tbl := range expectedTables {
		var name string
		err := store.Read.QueryRowContext(
			ctx,
			`SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`,
			tbl,
		).Scan(&name)
		if err != nil {
			t.Fatalf("expected table %q to exist: %v", tbl, err)
		}
	}

	// Verify recipient_key_version column exists on group_key_envelopes.
	var hasRecipientKeyVersion bool
	rows, err := store.Read.QueryContext(ctx, `PRAGMA table_info(group_key_envelopes)`)
	if err != nil {
		t.Fatalf("table_info group_key_envelopes: %v", err)
	}
	for rows.Next() {
		var (
			cid        int
			colName    string
			colType    string
			notNull    int
			dfltVal    sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &colName, &colType, &notNull, &dfltVal, &pk); err != nil {
			t.Fatalf("scan table_info: %v", err)
		}
		if colName == "recipient_key_version" {
			hasRecipientKeyVersion = true
		}
	}
	_ = rows.Close()
	if !hasRecipientKeyVersion {
		t.Fatalf("expected recipient_key_version column on group_key_envelopes")
	}

	if err := store.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	// Re-open the same DB to verify migration idempotency.
	store2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("re-Open(%q) failed: %v", dbPath, err)
	}
	defer store2.Close()

	var migCount int
	if err := store2.Read.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&migCount); err != nil {
		t.Fatalf("count schema_migrations: %v", err)
	}
	if migCount != 2 {
		t.Fatalf("expected 2 applied migrations, got %d", migCount)
	}
}

func TestMemoryModeAndRollback(t *testing.T) {
	ctx := context.Background()
	store, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open(:memory:) failed: %v", err)
	}
	defer store.Close()

	// Ensure rollback on error leaves no rows behind.
	sentinel := fmt.Errorf("force rollback")
	err = store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		if _, execErr := tx.ExecContext(ctx, `
			INSERT INTO conversations (id, type, last_seq, created_at_ms, updated_at_ms)
			VALUES ('c1', 'group', 0, 100, 100)`); execErr != nil {
			return execErr
		}
		return sentinel
	})
	if err != sentinel {
		t.Fatalf("expected sentinel error, got %v", err)
	}

	var count int
	if err := store.Read.QueryRowContext(ctx, `SELECT COUNT(*) FROM conversations`).Scan(&count); err != nil {
		t.Fatalf("count conversations: %v", err)
	}
	if count != 0 {
		t.Fatalf("expected 0 rows after rollback, got %d", count)
	}
}

func TestConcurrentReadWriteNoBusy(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "concurrent.db")

	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer store.Close()

	// Seed user and conversation.
	err = store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO users (id, username, username_lower, display_name, auth_salt, password_hash, created_at_ms, updated_at_ms)
			VALUES ('u1', 'alice', 'alice', 'Alice', X'00112233445566778899AABBCCDDEEFF', 'hash', 1000, 1000)`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO conversations (id, type, last_seq, created_at_ms, updated_at_ms)
			VALUES ('conv1', 'group', 0, 1000, 1000)`); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed failed: %v", err)
	}

	const (
		writerGoroutines = 20
		msgsPerWriter    = 10
		readerGoroutines = 20
	)

	var (
		wg      sync.WaitGroup
		errCh   = make(chan error, writerGoroutines*msgsPerWriter+readerGoroutines*20)
		stopCh  = make(chan struct{})
	)

	// Start concurrent readers against the WAL read pool.
	var readerWG sync.WaitGroup
	for r := 0; r < readerGoroutines; r++ {
		readerWG.Add(1)
		go func(id int) {
			defer readerWG.Done()
			for {
				select {
				case <-stopCh:
					return
				default:
					var lastSeq int64
					if err := store.Read.QueryRowContext(ctx, `SELECT last_seq FROM conversations WHERE id = 'conv1'`).Scan(&lastSeq); err != nil {
						errCh <- fmt.Errorf("reader %d query last_seq: %w", id, err)
						return
					}
					var msgCount int
					if err := store.Read.QueryRowContext(ctx, `SELECT COUNT(*) FROM messages WHERE conversation_id = 'conv1'`).Scan(&msgCount); err != nil {
						errCh <- fmt.Errorf("reader %d count messages: %w", id, err)
						return
					}
				}
			}
		}(r)
	}

	// Start 20 concurrent writers against the serialized write pool.
	for w := 0; w < writerGoroutines; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i := 0; i < msgsPerWriter; i++ {
				msgID := fmt.Sprintf("m-%02d-%02d", workerID, i)
				err := store.WithWriteTx(ctx, func(tx *sql.Tx) error {
					var seq int64
					if err := tx.QueryRowContext(ctx, `UPDATE conversations SET last_seq = last_seq + 1, updated_at_ms = ? WHERE id = 'conv1' RETURNING last_seq`, 2000+i).Scan(&seq); err != nil {
						return err
					}
					_, err := tx.ExecContext(ctx, `
						INSERT INTO messages (id, conversation_id, seq, client_msg_id, sender_id, msg_type, key_epoch, ciphertext, nonce, msg_salt, status, created_at_ms)
						VALUES (?, 'conv1', ?, ?, 'u1', 'text', 0, X'DEADBEEF', X'00112233445566778899AABB', X'00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF', 'normal', ?)`,
						msgID, seq, msgID, 2000+i,
					)
					return err
				})
				if err != nil {
					errCh <- fmt.Errorf("writer %d iter %d: %w", workerID, i, err)
				}
			}
		}(w)
	}

	wg.Wait()
	close(stopCh)
	readerWG.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent read/write error (possible SQLITE_BUSY): %v", err)
	}

	expectedTotal := int64(writerGoroutines * msgsPerWriter)
	var finalSeq, finalCount int64
	if err := store.Read.QueryRowContext(ctx, `SELECT last_seq FROM conversations WHERE id = 'conv1'`).Scan(&finalSeq); err != nil {
		t.Fatalf("query finalSeq: %v", err)
	}
	if err := store.Read.QueryRowContext(ctx, `SELECT COUNT(*) FROM messages WHERE conversation_id = 'conv1'`).Scan(&finalCount); err != nil {
		t.Fatalf("query finalCount: %v", err)
	}
	if finalSeq != expectedTotal || finalCount != expectedTotal {
		t.Fatalf("expected seq=%d count=%d, got seq=%d count=%d", expectedTotal, expectedTotal, finalSeq, finalCount)
	}
}

func TestCheckpointAndBackupTo(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "live.db")
	backupPath := filepath.Join(tmpDir, "backups", "hot-backup.db")

	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open live db: %v", err)
	}
	defer store.Close()

	if _, err := store.Write.ExecContext(ctx, `
		INSERT INTO users (id, username, username_lower, display_name, auth_salt, password_hash, created_at_ms, updated_at_ms)
		VALUES ('u-bak', 'bob', 'bob', 'Bob', X'0102030405060708090A0B0C0D0E0F10', 'pw-hash', 1234, 1234)`); err != nil {
		t.Fatalf("insert user: %v", err)
	}

	// Refuse backing up onto the live database path.
	if err := store.BackupTo(ctx, dbPath); err == nil {
		t.Fatalf("expected BackupTo live path to fail")
	}

	// Online backup while store is open.
	if err := store.BackupTo(ctx, backupPath); err != nil {
		t.Fatalf("BackupTo failed: %v", err)
	}
	// Re-running BackupTo over an existing backup file should also succeed cleanly.
	if err := store.BackupTo(ctx, backupPath); err != nil {
		t.Fatalf("second BackupTo failed: %v", err)
	}

	// Verify backup contents by opening backup DB independently.
	bakStore, err := Open(backupPath)
	if err != nil {
		t.Fatalf("Open backup db: %v", err)
	}
	defer bakStore.Close()

	var username string
	if err := bakStore.Read.QueryRowContext(ctx, `SELECT username FROM users WHERE id = 'u-bak'`).Scan(&username); err != nil {
		t.Fatalf("query user from backup: %v", err)
	}
	if username != "bob" {
		t.Fatalf("expected username 'bob' in backup, got %q", username)
	}

	// Graceful shutdown WAL checkpoint.
	if err := store.Checkpoint(ctx); err != nil {
		t.Fatalf("Checkpoint failed: %v", err)
	}
}
