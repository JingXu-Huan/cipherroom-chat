import { useEffect, useState } from 'react';
import {
  Check,
  Copy,
  KeyRound,
  LogOut,
  RefreshCw,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { formatErrorMessage } from '../../api/client';
import { cryptoService } from '../../crypto';
import { useAuthStore } from '../../stores/useAuthStore';
import { toast } from '../../stores/useToastStore';
import { copyToClipboard } from '../../utils/format';

type SetupMode = 'generated' | 'custom';

export function KeySetupModal() {
  const user = useAuthStore((s) => s.user);
  const completeKeyBootstrap = useAuthStore((s) => s.completeKeyBootstrap);
  const logout = useAuthStore((s) => s.logout);

  const [mode, setMode] = useState<SetupMode>('generated');
  const [generatedCode, setGeneratedCode] = useState('');
  const [customPassphrase, setCustomPassphrase] = useState('');
  const [confirmPassphrase, setConfirmPassphrase] = useState('');
  const [copied, setCopied] = useState(false);
  const [acknowledged, setAcknowledged] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setGeneratedCode(cryptoService.generateRecoveryCode());
  }, []);

  if (!user) return null;

  const regenerate = () => {
    setGeneratedCode(cryptoService.generateRecoveryCode());
    setCopied(false);
    setAcknowledged(false);
  };

  const handleCopy = async () => {
    const ok = await copyToClipboard(generatedCode);
    if (ok) {
      setCopied(true);
      toast.success('高熵恢复码已复制到剪贴板，请离线安全保存');
      setTimeout(() => setCopied(false), 2500);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    const passphrase = mode === 'generated' ? generatedCode : customPassphrase;
    if (mode === 'custom') {
      if (customPassphrase.trim().length < 12) {
        setError('自定义恢复口令长度不得少于 12 个字符');
        return;
      }
      if (customPassphrase !== confirmPassphrase) {
        setError('两次输入的恢复口令不一致');
        return;
      }
    }

    if (!acknowledged) {
      setError('请先勾选确认您已离线妥善保存恢复口令');
      return;
    }

    setSubmitting(true);
    try {
      await completeKeyBootstrap(passphrase);
    } catch (err: unknown) {
      setError(formatErrorMessage(err, '密钥初始化失败，请重试'));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="auth-shell">
      <div className="auth-card auth-card-wide">
        <div className="auth-brand">
          <div className="brand-mark brand-mark-emerald">
            <KeyRound size={24} />
          </div>
          <div>
            <h1>设置恢复口令</h1>
            <p>
              {user.display_name} (@{user.username})
            </p>
          </div>
        </div>

        <p className="helper-text">
          换设备登录时用于解锁历史消息，服务端无法找回，请妥善保存。
        </p>

        <div className="auth-tabs">
          <button
            type="button"
            className={`auth-tab${mode === 'generated' ? ' active' : ''}`}
            onClick={() => {
              setMode('generated');
              setError(null);
            }}
            disabled={submitting}
          >
            <Sparkles size={14} />
            <span>自动生成（推荐）</span>
          </button>
          <button
            type="button"
            className={`auth-tab${mode === 'custom' ? ' active' : ''}`}
            onClick={() => {
              setMode('custom');
              setError(null);
            }}
            disabled={submitting}
          >
            自定义口令
          </button>
        </div>

        <form className="auth-form" onSubmit={handleSubmit} autoComplete="off">
          {mode === 'generated' ? (
            <div className="recovery-code-panel">
              <div className="recovery-code-label">恢复码</div>
              <div className="recovery-code-value">{generatedCode}</div>
              <div className="recovery-code-actions">
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={handleCopy}
                  disabled={submitting}
                >
                  {copied ? <Check size={15} /> : <Copy size={15} />}
                  <span>{copied ? '已复制' : '复制恢复码'}</span>
                </button>
                <button
                  type="button"
                  className="btn btn-ghost"
                  onClick={regenerate}
                  disabled={submitting}
                >
                  <RefreshCw size={15} />
                  <span>重新生成</span>
                </button>
              </div>
            </div>
          ) : (
            <>
              <div className="field-group">
                <label htmlFor="setup-custom-pass">恢复口令（至少 12 个字符）</label>
                <input
                  id="setup-custom-pass"
                  type="password"
                  className="text-input"
                  placeholder="建议使用独立于登录密码的强口令"
                  value={customPassphrase}
                  onChange={(e) => setCustomPassphrase(e.target.value)}
                  autoComplete="new-password"
                  disabled={submitting}
                />
              </div>
              <div className="field-group">
                <label htmlFor="setup-confirm-pass">确认恢复口令</label>
                <input
                  id="setup-confirm-pass"
                  type="password"
                  className="text-input"
                  placeholder="再次输入恢复口令"
                  value={confirmPassphrase}
                  onChange={(e) => setConfirmPassphrase(e.target.value)}
                  autoComplete="new-password"
                  disabled={submitting}
                />
              </div>
            </>
          )}

          <label className="checkbox-row checkbox-box">
            <input
              type="checkbox"
              checked={acknowledged}
              onChange={(e) => setAcknowledged(e.target.checked)}
              disabled={submitting}
            />
            <span>我已保存此恢复口令</span>
          </label>

          {submitting && (
            <div className="stage-progress">
              <span className="spinner-dot" />
              <span>初始化中...</span>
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
            disabled={submitting}
          >
            <ShieldCheck size={17} />
            <span>{submitting ? '初始化中...' : '完成并进入'}</span>
          </button>
        </form>

        <div className="auth-sub-actions">
          <button
            type="button"
            className="btn-link-muted"
            onClick={() => void logout(false)}
            disabled={submitting}
          >
            <LogOut size={14} />
            <span>切换其他账号</span>
          </button>
        </div>
      </div>
    </div>
  );
}
