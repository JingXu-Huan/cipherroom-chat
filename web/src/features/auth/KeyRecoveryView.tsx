import { useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  KeyRound,
  LockOpen,
  LogOut,
  RefreshCw,
  RotateCcw,
} from 'lucide-react';
import { formatErrorMessage } from '../../api/client';
import { cryptoService } from '../../crypto';
import { useAuthStore } from '../../stores/useAuthStore';
import { toast } from '../../stores/useToastStore';
import { copyToClipboard } from '../../utils/format';

export function KeyRecoveryView() {
  const user = useAuthStore((s) => s.user);
  const recoverKeys = useAuthStore((s) => s.recoverKeys);
  const resetKeyPair = useAuthStore((s) => s.resetKeyPair);
  const logout = useAuthStore((s) => s.logout);

  const [passphrase, setPassphrase] = useState('');
  const [unlocking, setUnlocking] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Two-step reset key pair fallback
  const [showResetFlow, setShowResetFlow] = useState(false);
  const [resetConfirmText, setResetConfirmText] = useState('');
  const [newRecoveryCode, setNewRecoveryCode] = useState(() =>
    cryptoService.generateRecoveryCode()
  );
  const [copiedNewCode, setCopiedNewCode] = useState(false);
  const [resetAck, setResetAck] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [resetError, setResetError] = useState<string | null>(null);

  if (!user) return null;

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!passphrase.trim()) {
      setError('请输入您的密钥恢复口令');
      return;
    }

    setUnlocking(true);
    try {
      await recoverKeys(passphrase);
    } catch (err: unknown) {
      setError(
        formatErrorMessage(
          err,
          '恢复口令错误或认证标签校验失败，请检查输入后重试'
        )
      );
    } finally {
      setUnlocking(false);
    }
  };

  const handleCopyNewCode = async () => {
    const ok = await copyToClipboard(newRecoveryCode);
    if (ok) {
      setCopiedNewCode(true);
      toast.success('新恢复码已复制到剪贴板');
      setTimeout(() => setCopiedNewCode(false), 2000);
    }
  };

  const handleResetKeys = async (e: React.FormEvent) => {
    e.preventDefault();
    setResetError(null);
    if (resetConfirmText.trim().toUpperCase() !== 'RESET') {
      setResetError('请输入 RESET 以确认重置密钥对');
      return;
    }
    if (newRecoveryCode.trim().length < 12) {
      setResetError('新恢复口令长度不得少于 12 个字符');
      return;
    }
    if (!resetAck) {
      setResetError('请勾选确认您已保存新的恢复口令并了解历史消息将无法解密');
      return;
    }

    setResetting(true);
    try {
      await resetKeyPair(newRecoveryCode);
    } catch (err: unknown) {
      setResetError(formatErrorMessage(err, '重置密钥对失败'));
    } finally {
      setResetting(false);
    }
  };

  return (
    <div className="auth-shell">
      <div className="auth-card auth-card-wide">
        <div className="auth-brand">
          <div className="brand-mark brand-mark-amber">
            <KeyRound size={24} />
          </div>
          <div>
            <h1>输入恢复口令</h1>
            <p>
              {user.display_name} (@{user.username})
            </p>
          </div>
        </div>

        {!showResetFlow ? (
          <>
            <p className="helper-text">
              检测到新设备，请输入注册时保存的恢复口令以解锁历史消息。
            </p>

            <form className="auth-form" onSubmit={handleUnlock} autoComplete="off">
              <div className="field-group">
                <label htmlFor="recover-passphrase">恢复口令 / 恢复码</label>
                <input
                  id="recover-passphrase"
                  name="cipher_recovery_unlock"
                  type="password"
                  className="text-input mono-text"
                  placeholder="输入恢复口令或恢复码"
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                  autoComplete="new-password"
                  disabled={unlocking}
                />
              </div>

              {unlocking && (
                <div className="stage-progress">
                  <span className="spinner-dot" />
                  <span>正在解锁...</span>
                </div>
              )}

              {error && (
                <div className="inline-error" role="alert">
                  {error}
                </div>
              )}

              <button
                type="submit"
                className="btn btn-primary btn-block btn-lg"
                disabled={unlocking}
              >
                <LockOpen size={16} />
                <span>{unlocking ? '解锁中...' : '解锁进入'}</span>
              </button>
            </form>

            <div className="auth-sub-actions split-actions">
              <button
                type="button"
                className="btn-link-danger"
                onClick={() => {
                  setShowResetFlow(true);
                  setResetError(null);
                }}
                disabled={unlocking}
              >
                <RotateCcw size={14} />
                <span>忘记恢复口令？重置密钥对</span>
              </button>
              <button
                type="button"
                className="btn-link-muted"
                onClick={() => void logout(false)}
                disabled={unlocking}
              >
                <LogOut size={14} />
                <span>退出登录</span>
              </button>
            </div>
          </>
        ) : (
          <form className="auth-form" onSubmit={handleResetKeys}>
            <div className="danger-callout">
              <AlertTriangle size={18} />
              <div>
                <div className="danger-callout-title">重置密钥对</div>
                <p>重置后旧的历史消息在本设备将无法解密，仅影响重置前的记录。</p>
              </div>
            </div>

            <div className="recovery-code-panel">
              <div className="recovery-code-label">为新密钥对生成的恢复码（也可手动编辑）</div>
              <div className="input-with-action">
                <input
                  type="text"
                  className="text-input mono-text"
                  value={newRecoveryCode}
                  onChange={(e) => setNewRecoveryCode(e.target.value)}
                  disabled={resetting}
                />
                <button
                  type="button"
                  className="btn-ghost-sm"
                  onClick={handleCopyNewCode}
                  title="复制新恢复码"
                >
                  {copiedNewCode ? <Check size={14} /> : <Copy size={14} />}
                </button>
                <button
                  type="button"
                  className="btn-ghost-sm"
                  onClick={() =>
                    setNewRecoveryCode(cryptoService.generateRecoveryCode())
                  }
                  title="重新生成"
                >
                  <RefreshCw size={14} />
                </button>
              </div>
            </div>

            <div className="field-group">
              <label htmlFor="reset-confirm-word">
                二次确认：请输入 <code>RESET</code>
              </label>
              <input
                id="reset-confirm-word"
                type="text"
                className="text-input mono-text"
                placeholder="输入 RESET"
                value={resetConfirmText}
                onChange={(e) => setResetConfirmText(e.target.value)}
                disabled={resetting}
              />
            </div>

            <label className="checkbox-row checkbox-box">
              <input
                type="checkbox"
                checked={resetAck}
                onChange={(e) => setResetAck(e.target.checked)}
                disabled={resetting}
              />
              <span>我已知晓旧历史消息将无法解密，并已离线妥善保存新的恢复口令</span>
            </label>

            {resetError && (
              <div className="inline-error" role="alert">
                {resetError}
              </div>
            )}

            <div className="modal-actions-row">
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => setShowResetFlow(false)}
                disabled={resetting}
              >
                返回恢复口令解锁
              </button>
              <button
                type="submit"
                className="btn btn-danger"
                disabled={resetting}
              >
                {resetting ? '正在重置并加密备份...' : '确认重置密钥对'}
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}
