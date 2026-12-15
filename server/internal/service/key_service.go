package service

import (
	"context"
	"encoding/json"
	"strings"

	"chat-server/internal/domain"
	"chat-server/internal/security"
)

const (
	ed25519PubBytes   = 32
	x25519PubBytes    = 32
	ed25519SigBytes   = 64
	gcmNonceBytes     = 12
	backupKdfSaltLen  = 32
	maxBackupBlobSize = 64 * 1024 // 64 KiB sanity cap
	maxBatchBundles   = 500
)

// KeyService manages user E2EE public key bundles and encrypted private key cloud backups.
type KeyService struct {
	d *Deps
}

// KeyBackupInput represents the nested `backup` object in bootstrap and backup-update requests.
type KeyBackupInput struct {
	EncryptedBlobB64 string           `json:"encrypted_blob_b64"`
	CipherNonceB64   string           `json:"cipher_nonce_b64"`
	KdfAlg           string           `json:"kdf_alg"`
	KdfSaltB64       string           `json:"kdf_salt_b64"`
	KdfParams        domain.KdfParams `json:"kdf_params"`
}

// BootstrapKeysInput is the payload for PUT /api/v1/keys/bootstrap.
type BootstrapKeysInput struct {
	IdentitySignPubB64 string          `json:"identity_sign_pub_b64"`
	IdentityDHPubB64   string          `json:"identity_dh_pub_b64"`
	DHPubSignatureB64  string          `json:"dh_pub_signature_b64"`
	KeyVersion         int             `json:"key_version"`
	Backup             *KeyBackupInput `json:"backup"`
}

// BootstrapKeysResult is the response payload for PUT /api/v1/keys/bootstrap.
type BootstrapKeysResult struct {
	KeyVersion     int  `json:"key_version"`
	KeyInitialized bool `json:"key_initialized"`
}

// UpdateBackupInput is the payload for PUT /api/v1/keys/backup.
type UpdateBackupInput struct {
	IdentitySignPubB64 string          `json:"identity_sign_pub_b64"`
	IdentityDHPubB64   string          `json:"identity_dh_pub_b64"`
	DHPubSignatureB64  string          `json:"dh_pub_signature_b64"`
	KeyVersion         int             `json:"key_version"`
	Backup             *KeyBackupInput `json:"backup"`
}

// UpdateBackupResult is the response payload for PUT /api/v1/keys/backup.
type UpdateBackupResult struct {
	KeyVersion  int   `json:"key_version"`
	UpdatedAtMs int64 `json:"updated_at_ms"`
}

// BootstrapKeys atomically stores initial E2EE public keys and encrypted backup after
// verifying the client's Ed25519 self-signature binding their X25519 key to userID.
func (s *KeyService) BootstrapKeys(ctx context.Context, userID string, req BootstrapKeysInput) (*BootstrapKeysResult, error) {
	if req.KeyVersion != 1 {
		return nil, domain.ErrInvalidArgument("初始化密钥时 key_version 必须为 1")
	}

	// Reject duplicate bootstrap when user keys already exist; callers must use PUT /keys/backup.
	if _, err := s.d.Repo.GetUserKey(ctx, userID); err == nil {
		return nil, domain.ErrConflict(domain.CodeConflict, "密钥已初始化，如需重置请使用更新备份接口")
	} else if appErr, ok := domain.AsAppError(err); !ok || appErr.Code != domain.CodeNotFound {
		return nil, err
	}

	signPub, dhPub, sig, err := decodeAndVerifyPublicKeys(userID, req.KeyVersion, req.IdentitySignPubB64, req.IdentityDHPubB64, req.DHPubSignatureB64)
	if err != nil {
		return nil, err
	}

	nowMs := s.d.Clock.NowMs()
	backup, err := parseBackupInput(userID, req.KeyVersion, req.Backup, nowMs)
	if err != nil {
		return nil, err
	}

	userKey := &domain.UserKey{
		UserID:          userID,
		IdentitySignPub: signPub,
		IdentityDHPub:   dhPub,
		DHPubSignature:  sig,
		KeyVersion:      req.KeyVersion,
		CreatedAtMs:     nowMs,
		UpdatedAtMs:     nowMs,
	}

	if err := s.d.Repo.UpsertKeyAndBackupTx(ctx, userKey, backup, nowMs); err != nil {
		return nil, err
	}

	return &BootstrapKeysResult{
		KeyVersion:     req.KeyVersion,
		KeyInitialized: true,
	}, nil
}

// GetBackup returns the authenticated user's encrypted private key backup.
func (s *KeyService) GetBackup(ctx context.Context, userID string) (*domain.KeyBackupDTO, error) {
	b, err := s.d.Repo.GetUserKeyBackup(ctx, userID)
	if err != nil {
		return nil, err
	}
	dto := b.ToDTO()
	return &dto, nil
}

// UpdateBackup either updates only the encrypted backup (passphrase change) or rotates
// the user's identity key pair (key reset) when new public keys are supplied with key_version == current + 1.
func (s *KeyService) UpdateBackup(ctx context.Context, userID string, req UpdateBackupInput) (*UpdateBackupResult, error) {
	curKey, err := s.d.Repo.GetUserKey(ctx, userID)
	if err != nil {
		if appErr, ok := domain.AsAppError(err); ok && appErr.Code == domain.CodeNotFound {
			return nil, errKeyNotInitialized()
		}
		return nil, err
	}

	hasAnyPub := strings.TrimSpace(req.IdentitySignPubB64) != "" ||
		strings.TrimSpace(req.IdentityDHPubB64) != "" ||
		strings.TrimSpace(req.DHPubSignatureB64) != ""

	nowMs := s.d.Clock.NowMs()

	if hasAnyPub {
		expectedVer := curKey.KeyVersion + 1
		if req.KeyVersion != expectedVer {
			return nil, domain.ErrConflict(domain.CodeConflict, "重置密钥时 key_version 必须等于当前版本加 1").
				WithDetails(map[string]any{
					"current_key_version":  curKey.KeyVersion,
					"expected_key_version": expectedVer,
				})
		}

		signPub, dhPub, sig, err := decodeAndVerifyPublicKeys(userID, req.KeyVersion, req.IdentitySignPubB64, req.IdentityDHPubB64, req.DHPubSignatureB64)
		if err != nil {
			return nil, err
		}
		backup, err := parseBackupInput(userID, req.KeyVersion, req.Backup, nowMs)
		if err != nil {
			return nil, err
		}

		newKey := &domain.UserKey{
			UserID:          userID,
			IdentitySignPub: signPub,
			IdentityDHPub:   dhPub,
			DHPubSignature:  sig,
			KeyVersion:      req.KeyVersion,
			CreatedAtMs:     curKey.CreatedAtMs,
			UpdatedAtMs:     nowMs,
		}
		if err := s.d.Repo.UpsertKeyAndBackupTx(ctx, newKey, backup, nowMs); err != nil {
			return nil, err
		}
		return &UpdateBackupResult{
			KeyVersion:  req.KeyVersion,
			UpdatedAtMs: nowMs,
		}, nil
	}

	// Backup-only update (e.g., user changed recovery passphrase without resetting keys).
	keyVer := curKey.KeyVersion
	if req.KeyVersion > 0 && req.KeyVersion != curKey.KeyVersion {
		return nil, domain.ErrConflict(domain.CodeConflict, "仅更新备份时 key_version 必须与当前密钥版本一致").
			WithDetails(map[string]any{
				"current_key_version": curKey.KeyVersion,
			})
	}

	backup, err := parseBackupInput(userID, keyVer, req.Backup, nowMs)
	if err != nil {
		return nil, err
	}
	if err := s.d.Repo.UpdateKeyBackupOnlyTx(ctx, backup, nowMs); err != nil {
		return nil, err
	}
	return &UpdateBackupResult{
		KeyVersion:  keyVer,
		UpdatedAtMs: nowMs,
	}, nil
}

// BatchGetKeyBundles retrieves signed public key bundles for up to 500 user IDs.
func (s *KeyService) BatchGetKeyBundles(ctx context.Context, userIDs []string) ([]domain.KeyBundleDTO, error) {
	if len(userIDs) > maxBatchBundles {
		return nil, domain.ErrInvalidArgument("单次最多查询 500 个用户的公钥包")
	}
	return s.d.Repo.GetKeyBundlesByUserIDs(ctx, userIDs)
}

func decodeAndVerifyPublicKeys(userID string, keyVersion int, signPubB64, dhPubB64, sigB64 string) (signPub, dhPub, sig []byte, err error) {
	signPub, err = decodeBase64Strict(signPubB64)
	if err != nil || len(signPub) != ed25519PubBytes {
		return nil, nil, nil, domain.ErrInvalidArgument("identity_sign_pub_b64 必须为 32 字节 Base64")
	}
	dhPub, err = decodeBase64Strict(dhPubB64)
	if err != nil || len(dhPub) != x25519PubBytes {
		return nil, nil, nil, domain.ErrInvalidArgument("identity_dh_pub_b64 必须为 32 字节 Base64")
	}
	sig, err = decodeBase64Strict(sigB64)
	if err != nil || len(sig) != ed25519SigBytes {
		return nil, nil, nil, domain.ErrInvalidArgument("dh_pub_signature_b64 必须为 64 字节 Base64")
	}
	if !security.VerifyEd25519KeyBinding(userID, keyVersion, signPub, dhPub, sig) {
		return nil, nil, nil, domain.ErrInvalidArgument("公钥 Ed25519 自签名验证失败")
	}
	return signPub, dhPub, sig, nil
}

func parseBackupInput(userID string, keyVersion int, in *KeyBackupInput, nowMs int64) (*domain.UserKeyBackup, error) {
	if in == nil {
		return nil, domain.ErrInvalidArgument("缺少加密密钥备份参数 backup")
	}
	blob, err := decodeBase64Strict(in.EncryptedBlobB64)
	if err != nil || len(blob) == 0 || len(blob) > maxBackupBlobSize {
		return nil, domain.ErrInvalidArgument("backup.encrypted_blob_b64 不能为空且不得超过 64KB")
	}
	nonce, err := decodeBase64Strict(in.CipherNonceB64)
	if err != nil || len(nonce) != gcmNonceBytes {
		return nil, domain.ErrInvalidArgument("backup.cipher_nonce_b64 必须为 12 字节 Base64")
	}
	salt, err := decodeBase64Strict(in.KdfSaltB64)
	if err != nil || len(salt) != backupKdfSaltLen {
		return nil, domain.ErrInvalidArgument("backup.kdf_salt_b64 必须为 32 字节 Base64")
	}
	kdfAlg := strings.TrimSpace(in.KdfAlg)
	if kdfAlg == "" {
		kdfAlg = "argon2id"
	}
	if kdfAlg != "argon2id" {
		return nil, domain.ErrInvalidArgument("backup.kdf_alg 仅支持 argon2id")
	}
	if in.KdfParams.M == 0 || in.KdfParams.T == 0 || in.KdfParams.P == 0 {
		return nil, domain.ErrInvalidArgument("backup.kdf_params 参数无效")
	}
	paramsBytes, err := json.Marshal(in.KdfParams)
	if err != nil {
		return nil, domain.ErrInternal(err)
	}
	return &domain.UserKeyBackup{
		UserID:        userID,
		EncryptedBlob: blob,
		CipherNonce:   nonce,
		KdfAlg:        kdfAlg,
		KdfSalt:       salt,
		KdfParamsJSON: string(paramsBytes),
		KeyVersion:    keyVersion,
		UpdatedAtMs:   nowMs,
	}, nil
}
