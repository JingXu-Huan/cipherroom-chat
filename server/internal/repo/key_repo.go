package repo

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"

	"chat-server/internal/domain"
)

// UpsertKeyAndBackupTx atomically writes user_keys, user_key_backups, and marks users.key_initialized = 1.
func (r *Repository) UpsertKeyAndBackupTx(ctx context.Context, key *domain.UserKey, backup *domain.UserKeyBackup, nowMs int64) error {
	return r.store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		createdAt := key.CreatedAtMs
		if createdAt == 0 {
			createdAt = nowMs
		}
		updatedAt := key.UpdatedAtMs
		if updatedAt == 0 {
			updatedAt = nowMs
		}
		keyVer := key.KeyVersion
		if keyVer <= 0 {
			keyVer = 1
		}

		const upsertKeySQL = `
			INSERT INTO user_keys (
				user_id, identity_sign_pub, identity_dh_pub, dh_pub_signature,
				key_version, created_at_ms, updated_at_ms
			) VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(user_id) DO UPDATE SET
				identity_sign_pub = excluded.identity_sign_pub,
				identity_dh_pub   = excluded.identity_dh_pub,
				dh_pub_signature  = excluded.dh_pub_signature,
				key_version       = excluded.key_version,
				updated_at_ms     = excluded.updated_at_ms`

		if _, err := tx.ExecContext(ctx, upsertKeySQL,
			key.UserID,
			key.IdentitySignPub,
			key.IdentityDHPub,
			key.DHPubSignature,
			keyVer,
			createdAt,
			updatedAt,
		); err != nil {
			if isForeignKeyConstraintErr(err) {
				return domain.ErrNotFound("用户不存在")
			}
			return domain.ErrInternal(fmt.Errorf("upsert user_keys: %w", err))
		}

		kdfAlg := backup.KdfAlg
		if kdfAlg == "" {
			kdfAlg = "argon2id"
		}
		backupUpdatedAt := backup.UpdatedAtMs
		if backupUpdatedAt == 0 {
			backupUpdatedAt = nowMs
		}
		backupKeyVer := backup.KeyVersion
		if backupKeyVer <= 0 {
			backupKeyVer = keyVer
		}

		const upsertBackupSQL = `
			INSERT INTO user_key_backups (
				user_id, encrypted_blob, cipher_nonce, kdf_alg, kdf_salt,
				kdf_params_json, key_version, updated_at_ms
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(user_id) DO UPDATE SET
				encrypted_blob  = excluded.encrypted_blob,
				cipher_nonce    = excluded.cipher_nonce,
				kdf_alg         = excluded.kdf_alg,
				kdf_salt        = excluded.kdf_salt,
				kdf_params_json = excluded.kdf_params_json,
				key_version     = excluded.key_version,
				updated_at_ms   = excluded.updated_at_ms`

		if _, err := tx.ExecContext(ctx, upsertBackupSQL,
			backup.UserID,
			backup.EncryptedBlob,
			backup.CipherNonce,
			kdfAlg,
			backup.KdfSalt,
			backup.KdfParamsJSON,
			backupKeyVer,
			backupUpdatedAt,
		); err != nil {
			return domain.ErrInternal(fmt.Errorf("upsert user_key_backups: %w", err))
		}

		res, err := tx.ExecContext(
			ctx,
			`UPDATE users SET key_initialized = 1, updated_at_ms = ? WHERE id = ?`,
			nowMs,
			key.UserID,
		)
		if err != nil {
			return domain.ErrInternal(fmt.Errorf("mark user key_initialized: %w", err))
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return domain.ErrNotFound("用户不存在")
		}
		return nil
	})
}

// GetUserKey retrieves a user's public key bundle record.
func (r *Repository) GetUserKey(ctx context.Context, userID string) (*domain.UserKey, error) {
	const q = `
		SELECT user_id, identity_sign_pub, identity_dh_pub, dh_pub_signature,
		       key_version, created_at_ms, updated_at_ms
		FROM user_keys
		WHERE user_id = ?`

	var k domain.UserKey
	err := r.store.Read.QueryRowContext(ctx, q, userID).Scan(
		&k.UserID,
		&k.IdentitySignPub,
		&k.IdentityDHPub,
		&k.DHPubSignature,
		&k.KeyVersion,
		&k.CreatedAtMs,
		&k.UpdatedAtMs,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound("用户公钥不存在")
	}
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("get user key: %w", err))
	}
	return &k, nil
}

// GetKeyBundlesByUserIDs batch-fetches signed public key bundles joined with user metadata.
func (r *Repository) GetKeyBundlesByUserIDs(ctx context.Context, userIDs []string) ([]domain.KeyBundleDTO, error) {
	ids := dedupeStrings(userIDs)
	if len(ids) == 0 {
		return []domain.KeyBundleDTO{}, nil
	}

	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}

	q := `
		SELECT uk.user_id, u.username, u.display_name,
		       uk.identity_sign_pub, uk.identity_dh_pub, uk.dh_pub_signature, uk.key_version
		FROM user_keys uk
		JOIN users u ON u.id = uk.user_id
		WHERE uk.user_id IN (` + placeholders(len(ids)) + `)`

	rows, err := r.store.Read.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("batch get key bundles: %w", err))
	}
	defer rows.Close()

	bundles := make([]domain.KeyBundleDTO, 0, len(ids))
	for rows.Next() {
		var (
			b       domain.KeyBundleDTO
			signPub []byte
			dhPub   []byte
			dhSig   []byte
		)
		if err := rows.Scan(
			&b.UserID,
			&b.Username,
			&b.DisplayName,
			&signPub,
			&dhPub,
			&dhSig,
			&b.KeyVersion,
		); err != nil {
			return nil, domain.ErrInternal(fmt.Errorf("scan key bundle: %w", err))
		}
		b.IdentitySignPubB64 = base64.StdEncoding.EncodeToString(signPub)
		b.IdentityDHPubB64 = base64.StdEncoding.EncodeToString(dhPub)
		b.DHPubSignatureB64 = base64.StdEncoding.EncodeToString(dhSig)
		bundles = append(bundles, b)
	}
	if err := rows.Err(); err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("iterate key bundles: %w", err))
	}
	return bundles, nil
}

// GetUserKeyBackup retrieves a user's encrypted private key backup blob.
func (r *Repository) GetUserKeyBackup(ctx context.Context, userID string) (*domain.UserKeyBackup, error) {
	const q = `
		SELECT user_id, encrypted_blob, cipher_nonce, kdf_alg, kdf_salt,
		       kdf_params_json, key_version, updated_at_ms
		FROM user_key_backups
		WHERE user_id = ?`

	var b domain.UserKeyBackup
	err := r.store.Read.QueryRowContext(ctx, q, userID).Scan(
		&b.UserID,
		&b.EncryptedBlob,
		&b.CipherNonce,
		&b.KdfAlg,
		&b.KdfSalt,
		&b.KdfParamsJSON,
		&b.KeyVersion,
		&b.UpdatedAtMs,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound("密钥备份不存在")
	}
	if err != nil {
		return nil, domain.ErrInternal(fmt.Errorf("get user key backup: %w", err))
	}
	return &b, nil
}

// HasUserKeyBackup reports whether the user has uploaded an encrypted private key backup.
func (r *Repository) HasUserKeyBackup(ctx context.Context, userID string) (bool, error) {
	var exists int
	err := r.store.Read.QueryRowContext(
		ctx,
		`SELECT EXISTS(SELECT 1 FROM user_key_backups WHERE user_id = ?)`,
		userID,
	).Scan(&exists)
	if err != nil {
		return false, domain.ErrInternal(fmt.Errorf("check user key backup: %w", err))
	}
	return exists == 1, nil
}

// UpdateKeyBackupOnlyTx updates the user's encrypted backup without replacing their public key pair.
func (r *Repository) UpdateKeyBackupOnlyTx(ctx context.Context, backup *domain.UserKeyBackup, nowMs int64) error {
	return r.store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var currentKeyVer int
		err := tx.QueryRowContext(ctx, `SELECT key_version FROM user_keys WHERE user_id = ?`, backup.UserID).Scan(&currentKeyVer)
		if errors.Is(err, sql.ErrNoRows) {
			return domain.ErrNotFound("用户尚未初始化密钥")
		}
		if err != nil {
			return domain.ErrInternal(fmt.Errorf("query current key_version: %w", err))
		}

		kdfAlg := backup.KdfAlg
		if kdfAlg == "" {
			kdfAlg = "argon2id"
		}
		keyVer := backup.KeyVersion
		if keyVer <= 0 {
			keyVer = currentKeyVer
		}
		updatedAt := nowMs
		if backup.UpdatedAtMs > 0 {
			updatedAt = backup.UpdatedAtMs
		}

		const q = `
			INSERT INTO user_key_backups (
				user_id, encrypted_blob, cipher_nonce, kdf_alg, kdf_salt,
				kdf_params_json, key_version, updated_at_ms
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(user_id) DO UPDATE SET
				encrypted_blob  = excluded.encrypted_blob,
				cipher_nonce    = excluded.cipher_nonce,
				kdf_alg         = excluded.kdf_alg,
				kdf_salt        = excluded.kdf_salt,
				kdf_params_json = excluded.kdf_params_json,
				key_version     = excluded.key_version,
				updated_at_ms   = excluded.updated_at_ms`

		if _, err := tx.ExecContext(ctx, q,
			backup.UserID,
			backup.EncryptedBlob,
			backup.CipherNonce,
			kdfAlg,
			backup.KdfSalt,
			backup.KdfParamsJSON,
			keyVer,
			updatedAt,
		); err != nil {
			return domain.ErrInternal(fmt.Errorf("update key backup: %w", err))
		}
		return nil
	})
}
