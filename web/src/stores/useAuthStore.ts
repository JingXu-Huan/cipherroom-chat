import { create } from 'zustand';
import { apiClient, formatErrorMessage, isApiError, setSessionToken } from '../api/client';
import type { UserDTO } from '../api/types';
import { cryptoService } from '../crypto';
import type { LocalIdentityKeys } from '../crypto/types';
import { localStorageService } from '../storage';
import { wsClient } from '../ws/client';
import { toast } from './useToastStore';

export type KeyStatus = 'uninitialized' | 'locked_needs_recovery' | 'unlocked';

export interface BannedNotice {
  reason: string;
  bannedUntilMs: number | null;
}

export interface RegisterParams {
  username: string;
  displayName: string;
  password: string;
  challengeId: string;
  captchaAnswer: string;
  powSeed: string;
  powDifficulty: number;
  website?: string;
  onStageChange?: (stage: string) => void;
}

export interface LoginParams {
  username: string;
  password: string;
  challengeId?: string;
  captchaAnswer?: string;
  powSeed?: string;
  powDifficulty?: number;
  onStageChange?: (stage: string) => void;
}

export interface LoginResult {
  ok: boolean;
  challengeRequired?: boolean;
  banned?: boolean;
  error?: string;
}

interface AuthState {
  user: UserDTO | null;
  hasKeyBackup: boolean;
  keyStatus: KeyStatus;
  localIdentity: LocalIdentityKeys | null;
  authLoading: boolean;
  bannedNotice: BannedNotice | null;

  clearBannedNotice: () => void;
  checkSession: () => Promise<void>;
  register: (params: RegisterParams) => Promise<void>;
  login: (params: LoginParams) => Promise<LoginResult>;
  completeKeyBootstrap: (recoveryPassphrase: string) => Promise<void>;
  recoverKeys: (recoveryPassphrase: string) => Promise<void>;
  resetKeyPair: (newRecoveryPassphrase: string) => Promise<void>;
  changeRecoveryPassphrase: (newRecoveryPassphrase: string) => Promise<void>;
  logout: (clearLocalKeys?: boolean) => Promise<void>;
  handleForceDisconnect: (reason: string, detail: string) => void;
}

function extractBannedNotice(err: unknown): BannedNotice {
  if (isApiError(err)) {
    const details = err.details;
    const rawReason =
      details && typeof details.ban_reason === 'string' && details.ban_reason.trim()
        ? details.ban_reason
        : err.message || '账号已被超级管理员封禁';
    const rawUntil =
      details && typeof details.banned_until_ms === 'number'
        ? details.banned_until_ms
        : null;
    return {
      reason: rawReason,
      bannedUntilMs: rawUntil,
    };
  }
  return {
    reason: formatErrorMessage(err, '账号已被封禁'),
    bannedUntilMs: null,
  };
}

async function resolveKeyStateForUser(
  user: UserDTO
): Promise<{ keyStatus: KeyStatus; localIdentity: LocalIdentityKeys | null }> {
  if (!user.key_initialized) {
    return { keyStatus: 'uninitialized', localIdentity: null };
  }

  const local = await localStorageService.getIdentity(user.id);
  if (!local) {
    return { keyStatus: 'locked_needs_recovery', localIdentity: null };
  }

  // Cross-check local key version against server's public bundle so a key reset
  // performed on another device prompts recovery of the latest backup.
  try {
    const { bundles } = await apiClient.getKeyBundlesBatch([user.id]);
    const serverBundle = bundles.find((b) => b.user_id === user.id);
    if (
      serverBundle &&
      (serverBundle.key_version !== local.key_version ||
        serverBundle.identity_sign_pub_b64 !== local.ik_sign_pub_b64)
    ) {
      return { keyStatus: 'locked_needs_recovery', localIdentity: null };
    }
  } catch {
    // Best-effort check; keep local unlocked state if bundle fetch transiently fails
  }

  return { keyStatus: 'unlocked', localIdentity: local };
}

export const useAuthStore = create<AuthState>((set, get) => ({
  user: null,
  hasKeyBackup: false,
  keyStatus: 'uninitialized',
  localIdentity: null,
  authLoading: true,
  bannedNotice: null,

  clearBannedNotice: () => set({ bannedNotice: null }),

  checkSession: async () => {
    set({ authLoading: true });
    try {
      const { user, has_key_backup } = await apiClient.getMe();
      const { keyStatus, localIdentity } = await resolveKeyStateForUser(user);
      set({
        user,
        hasKeyBackup: has_key_backup,
        keyStatus,
        localIdentity,
        authLoading: false,
        bannedNotice: null,
      });
    } catch (err: unknown) {
      if (isApiError(err) && err.code === 'USER_BANNED') {
        set({
          user: null,
          hasKeyBackup: false,
          keyStatus: 'uninitialized',
          localIdentity: null,
          authLoading: false,
          bannedNotice: extractBannedNotice(err),
        });
        return;
      }
      set({
        user: null,
        hasKeyBackup: false,
        keyStatus: 'uninitialized',
        localIdentity: null,
        authLoading: false,
      });
      setSessionToken(null);
    }
  },

  register: async ({
    username,
    displayName,
    password,
    challengeId,
    captchaAnswer,
    powSeed,
    powDifficulty,
    website = '',
    onStageChange,
  }) => {
    onStageChange?.('正在本地派生认证摘要（Argon2id）...');
    const authSaltB64 = cryptoService.generateAuthSaltB64();
    const authVerifierB64 = await cryptoService.deriveAuthVerifier(
      password,
      authSaltB64
    );

    let powNonce = '0';
    if (powDifficulty > 0 && powSeed) {
      onStageChange?.(`正在完成轻量安全计算（PoW ${powDifficulty} bit）...`);
      powNonce = await cryptoService.solvePow(powSeed, powDifficulty);
    }

    onStageChange?.('正在提交注册信息...');
    const { user, session_token } = await apiClient.register({
      username: username.trim(),
      display_name: displayName.trim() || username.trim(),
      auth_salt_b64: authSaltB64,
      auth_verifier_b64: authVerifierB64,
      challenge_id: challengeId,
      captcha_answer: captchaAnswer.trim(),
      pow_nonce: powNonce,
      website,
    });
    if (session_token) {
      setSessionToken(session_token);
    }

    set({
      user,
      hasKeyBackup: false,
      keyStatus: 'uninitialized',
      localIdentity: null,
      bannedNotice: null,
    });
  },

  login: async ({
    username,
    password,
    challengeId,
    captchaAnswer,
    powSeed,
    powDifficulty,
    onStageChange,
  }) => {
    const cleanUsername = username.trim();
    try {
      onStageChange?.('正在获取认证参数...');
      const authParams = await apiClient.getAuthParams(cleanUsername);

      if (authParams.challenge_required && !challengeId) {
        return {
          ok: false,
          challengeRequired: true,
          error: '检测到多次登录失败，请先完成图形验证码',
        };
      }

      onStageChange?.('正在本地派生认证摘要（Argon2id）...');
      const authVerifierB64 = await cryptoService.deriveAuthVerifier(
        password,
        authParams.auth_salt_b64
      );

      let powNonce: string | undefined;
      if (challengeId) {
        if (powDifficulty && powDifficulty > 0 && powSeed) {
          onStageChange?.(`正在完成轻量安全计算（PoW ${powDifficulty} bit）...`);
          powNonce = await cryptoService.solvePow(powSeed, powDifficulty);
        } else {
          powNonce = '0';
        }
      }

      onStageChange?.('正在验证身份...');
      const { user, has_key_backup, session_token } = await apiClient.login({
        username: cleanUsername,
        auth_verifier_b64: authVerifierB64,
        challenge_id: challengeId,
        captcha_answer: captchaAnswer?.trim(),
        pow_nonce: powNonce,
      });
      if (session_token) {
        setSessionToken(session_token);
      }

      const { keyStatus, localIdentity } = await resolveKeyStateForUser(user);
      set({
        user,
        hasKeyBackup: has_key_backup,
        keyStatus,
        localIdentity,
        bannedNotice: null,
      });
      return { ok: true };
    } catch (err: unknown) {
      if (isApiError(err)) {
        if (err.code === 'CHALLENGE_REQUIRED') {
          return {
            ok: false,
            challengeRequired: true,
            error: err.message || '请先完成图形验证码',
          };
        }
        if (err.code === 'USER_BANNED') {
          const notice = extractBannedNotice(err);
          set({ bannedNotice: notice });
          return {
            ok: false,
            banned: true,
            error: notice.reason,
          };
        }
      }
      return {
        ok: false,
        error: formatErrorMessage(err, '登录失败，请检查用户名和密码'),
      };
    }
  },

  completeKeyBootstrap: async (recoveryPassphrase: string) => {
    const currentUser = get().user;
    if (!currentUser) {
      throw new Error('当前未登录');
    }

    const bundle = await cryptoService.createIdentityAndBackup(
      currentUser.id,
      1,
      recoveryPassphrase
    );

    const res = await apiClient.bootstrapKeys({
      identity_sign_pub_b64: bundle.identity.ik_sign_pub_b64,
      identity_dh_pub_b64: bundle.identity.ik_dh_pub_b64,
      dh_pub_signature_b64: bundle.identity.dh_pub_signature_b64,
      key_version: bundle.identity.key_version,
      backup: bundle.backup,
    });

    await localStorageService.saveIdentity(bundle.identity);

    set({
      user: {
        ...currentUser,
        key_initialized: res.key_initialized,
      },
      hasKeyBackup: true,
      localIdentity: bundle.identity,
      keyStatus: 'unlocked',
    });
    toast.success('端到端加密密钥已生成并完成安全备份');
  },

  recoverKeys: async (recoveryPassphrase: string) => {
    const currentUser = get().user;
    if (!currentUser) {
      throw new Error('当前未登录');
    }

    const backup = await apiClient.getKeyBackup();
    let expectedSignPubB64: string | undefined;
    let expectedDhPubB64: string | undefined;

    try {
      const { bundles } = await apiClient.getKeyBundlesBatch([currentUser.id]);
      const mine = bundles.find((b) => b.user_id === currentUser.id);
      if (mine) {
        expectedSignPubB64 = mine.identity_sign_pub_b64;
        expectedDhPubB64 = mine.identity_dh_pub_b64;
      }
    } catch {
      // Proceed with AEAD verification alone if public bundle lookup fails
    }

    const identity = await cryptoService.decryptKeyBackup({
      userId: currentUser.id,
      keyVersion: backup.key_version,
      recoveryPassphrase,
      encryptedBlobB64: backup.encrypted_blob_b64,
      cipherNonceB64: backup.cipher_nonce_b64,
      kdfSaltB64: backup.kdf_salt_b64,
      kdfParams: backup.kdf_params,
      expectedSignPubB64,
      expectedDhPubB64,
    });

    await localStorageService.saveIdentity(identity);
    set({
      localIdentity: identity,
      keyStatus: 'unlocked',
    });
    toast.success('密钥备份已成功解锁并同步至本机安全存储');
  },

  resetKeyPair: async (newRecoveryPassphrase: string) => {
    const currentUser = get().user;
    if (!currentUser) {
      throw new Error('当前未登录');
    }

    if (!currentUser.key_initialized) {
      await get().completeKeyBootstrap(newRecoveryPassphrase);
      return;
    }

    let currentVersion = get().localIdentity?.key_version ?? 0;
    if (currentVersion === 0) {
      try {
        const backup = await apiClient.getKeyBackup();
        currentVersion = backup.key_version;
      } catch {
        try {
          const { bundles } = await apiClient.getKeyBundlesBatch([currentUser.id]);
          const mine = bundles.find((b) => b.user_id === currentUser.id);
          currentVersion = mine?.key_version ?? 1;
        } catch {
          currentVersion = 1;
        }
      }
    }

    const nextVersion = currentVersion + 1;
    const bundle = await cryptoService.createIdentityAndBackup(
      currentUser.id,
      nextVersion,
      newRecoveryPassphrase
    );

    await apiClient.updateKeyBackup({
      identity_sign_pub_b64: bundle.identity.ik_sign_pub_b64,
      identity_dh_pub_b64: bundle.identity.ik_dh_pub_b64,
      dh_pub_signature_b64: bundle.identity.dh_pub_signature_b64,
      key_version: nextVersion,
      backup: bundle.backup,
    });

    await localStorageService.saveIdentity(bundle.identity);
    set({
      user: { ...currentUser, key_initialized: true },
      hasKeyBackup: true,
      localIdentity: bundle.identity,
      keyStatus: 'unlocked',
    });
    toast.warning(
      `已重置为第 v${nextVersion} 代新密钥对。此前旧私钥加密的历史消息在本设备将无法解密。`,
      '密钥对已重置'
    );
  },

  changeRecoveryPassphrase: async (newRecoveryPassphrase: string) => {
    const currentIdentity = get().localIdentity;
    if (!currentIdentity) {
      throw new Error('当前本地私钥未解锁');
    }

    const newBackup = await cryptoService.reencryptKeyBackup(
      currentIdentity,
      newRecoveryPassphrase
    );

    await apiClient.updateKeyBackup({
      key_version: currentIdentity.key_version,
      backup: newBackup,
    });
    toast.success('云端加密备份的恢复口令已更新');
  },

  logout: async (clearLocalKeys = false) => {
    const currentUser = get().user;
    wsClient.disconnect();
    try {
      await apiClient.logout();
    } catch {
      // Ignore network/401 errors during logout
    }
    setSessionToken(null);
    if (clearLocalKeys && currentUser) {
      try {
        await localStorageService.clearUserSessionData(currentUser.id);
      } catch {
        // Ignore IndexedDB cleanup error
      }
    }
    set({
      user: null,
      hasKeyBackup: false,
      keyStatus: 'uninitialized',
      localIdentity: null,
    });
  },

  handleForceDisconnect: (reason: string, detail: string) => {
    wsClient.disconnect();
    setSessionToken(null);
    const isBanned = reason === 'user_banned';
    set({
      user: null,
      hasKeyBackup: false,
      keyStatus: 'uninitialized',
      localIdentity: null,
      bannedNotice: isBanned
        ? {
            reason: detail || '您的账号已被超级管理员封禁，连接已强制断开',
            bannedUntilMs: null,
          }
        : null,
    });
    if (isBanned) {
      toast.error(detail || '账号已被封禁，已强制下线', '强制断连');
    } else {
      toast.warning(detail || '会话已失效，请重新登录', '登录状态失效');
    }
  },
}));
