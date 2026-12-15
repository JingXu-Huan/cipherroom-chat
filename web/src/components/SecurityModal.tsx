import { useEffect, useState } from 'react';
import {
  Bell,
  Check,
  Copy,
  Download,
  KeyRound,
  LogOut,
  RefreshCw,
  ShieldCheck,
  X,
} from 'lucide-react';
import { apiClient, formatErrorMessage, type AppVersionDTO } from '../api/client';
import { cryptoService } from '../crypto';
import { useAuthStore } from '../stores/useAuthStore';
import { toast } from '../stores/useToastStore';
import { copyToClipboard } from '../utils/format';
import { notifications, type NotificationPermissionState } from '../utils/notifications';
import { APP_BUILD, APP_VERSION } from '../version';

interface SecurityModalProps {
  onClose: () => void;
}

export function SecurityModal({ onClose }: SecurityModalProps) {
  const user = useAuthStore((s) => s.user);
  const localIdentity = useAuthStore((s) => s.localIdentity);
  const changeRecoveryPassphrase = useAuthStore((s) => s.changeRecoveryPassphrase);
  const logout = useAuthStore((s) => s.logout);

  const [newPassphrase, setNewPassphrase] = useState('');
  const [confirmPassphrase, setConfirmPassphrase] = useState('');
  const [savedConfirmed, setSavedConfirmed] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [copiedCode, setCopiedCode] = useState(false);
  const [copiedPub, setCopiedPub] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [clearLocalOnLogout, setClearLocalOnLogout] = useState(false);
  const [loggingOut, setLoggingOut] = useState(false);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [updateInfo, setUpdateInfo] = useState<AppVersionDTO | null>(null);
  const [upToDate, setUpToDate] = useState(false);
  const [notifStatus, setNotifStatus] = useState<NotificationPermissionState>('prompt');

  useEffect(() => {
    void notifications.getPermissionStatus().then(setNotifStatus);
  }, []);

  if (!user || !localIdentity) return null;

  const handleGenerateCode = () => {
    const code = cryptoService.generateRecoveryCode();
    setNewPassphrase(code);
    setConfirmPassphrase(code);
    setSavedConfirmed(false);
    setError(null);
  };

  const handleCopyCode = async () => {
    if (!newPassphrase) return;
    const ok = await copyToClipboard(newPassphrase);
    if (ok) {
      setCopiedCode(true);
      toast.success('已复制');
      setTimeout(() => setCopiedCode(false), 2000);
    }
  };

  const handleCopyPub = async () => {
    const ok = await copyToClipboard(localIdentity.ik_sign_pub_b64);
    if (ok) {
      setCopiedPub(true);
      toast.success('已复制');
      setTimeout(() => setCopiedPub(false), 2000);
    }
  };

  const handleUpdatePassphrase = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (newPassphrase.trim().length < 12) {
      setError('口令至少需要 12 位');
      return;
    }
    if (newPassphrase !== confirmPassphrase) {
      setError('两次输入的口令不一致');
      return;
    }
    if (!savedConfirmed) {
      setError('请确认已保存新口令');
      return;
    }

    setSubmitting(true);
    try {
      await changeRecoveryPassphrase(newPassphrase);
      setNewPassphrase('');
      setConfirmPassphrase('');
      setSavedConfirmed(false);
    } catch (err: unknown) {
      setError(formatErrorMessage(err, '更新失败'));
    } finally {
      setSubmitting(false);
    }
  };

  const handleRequestNotif = async () => {
    const next = await notifications.requestPermission(true);
    setNotifStatus(next);
    if (next === 'granted') {
      toast.success('系统通知已开启');
      await notifications.notify('CipherRoom', '系统通知已开启，您将及时收到新消息提醒', 'test', true);
    } else if (next === 'denied') {
      toast.warning('系统通知权限被拒绝，请在系统设置中手动开启');
    }
  };

  const handleTestNotif = async () => {
    await notifications.notify('CipherRoom 测试通知', '系统通知工作正常', 'test', true);
    toast.success('已发送测试通知');
  };

  const handleCheckUpdate = async () => {
    setCheckingUpdate(true);
    setUpToDate(false);
    try {
      const info = await apiClient.getAppVersion();
      if (info.build > APP_BUILD && info.apk_url) {
        setUpdateInfo(info);
      } else {
        setUpdateInfo(null);
        setUpToDate(true);
        toast.success(`当前已是最新版本 v${APP_VERSION}`);
      }
    } catch (err: unknown) {
      toast.error(formatErrorMessage(err, '检查更新失败'));
    } finally {
      setCheckingUpdate(false);
    }
  };

  const handleLogout = async () => {
    setLoggingOut(true);
    try {
      await logout(clearLocalOnLogout);
      onClose();
    } finally {
      setLoggingOut(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal-card modal-sm"
        role="dialog"
        aria-modal="true"
        aria-label="安全设置"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <div className="modal-title-row">
            <ShieldCheck size={19} className="text-blue" />
            <h3>安全设置</h3>
          </div>
          <button
            type="button"
            className="icon-btn"
            onClick={onClose}
            aria-label="关闭"
          >
            <X size={18} />
          </button>
        </div>

        <div className="modal-body">
          <div className="security-summary-card">
            <div className="security-summary-row">
              <span className="muted-label">账号</span>
              <span className="mono-text">
                {user.display_name} (@{user.username})
              </span>
            </div>
            <div className="security-summary-row">
              <span className="muted-label">密钥</span>
              <span className="badge badge-emerald">
                v{localIdentity.key_version}
              </span>
            </div>
            <div className="security-pub-box">
              <div className="muted-label">身份公钥</div>
              <div className="copy-line">
                <code className="mono-truncate">{localIdentity.ik_sign_pub_b64}</code>
                <button
                  type="button"
                  className="btn-ghost-sm"
                  onClick={handleCopyPub}
                  title="复制"
                >
                  {copiedPub ? <Check size={14} /> : <Copy size={14} />}
                </button>
              </div>
            </div>
          </div>

          <form
            className="form-section"
            onSubmit={handleUpdatePassphrase}
            autoComplete="off"
          >
            {/* Hidden dummy inputs absorb browser password-manager autofill */}
            <input
              type="text"
              name="fake_username"
              autoComplete="username"
              className="honeypot-field"
              tabIndex={-1}
              aria-hidden="true"
              readOnly
            />
            <input
              type="password"
              name="fake_password"
              autoComplete="current-password"
              className="honeypot-field"
              tabIndex={-1}
              aria-hidden="true"
              readOnly
            />

            <div className="section-title-row">
              <div className="section-title">
                <KeyRound size={15} />
                <span>修改恢复口令</span>
              </div>
              <button
                type="button"
                className="btn-ghost-sm"
                onClick={handleGenerateCode}
              >
                <RefreshCw size={13} />
                <span>随机生成</span>
              </button>
            </div>

            <div className="field-group">
              <label htmlFor="sec-new-pass">新口令（至少 12 位）</label>
              <div className="input-with-action">
                <input
                  id="sec-new-pass"
                  name="cipher_recovery_new"
                  type="text"
                  className="text-input mono-text"
                  placeholder="输入新恢复口令"
                  value={newPassphrase}
                  onChange={(e) => setNewPassphrase(e.target.value)}
                  autoComplete="new-password"
                />
                {newPassphrase && (
                  <button
                    type="button"
                    className="btn-ghost-sm"
                    onClick={handleCopyCode}
                    title="复制"
                  >
                    {copiedCode ? <Check size={14} /> : <Copy size={14} />}
                  </button>
                )}
              </div>
            </div>

            <div className="field-group">
              <label htmlFor="sec-confirm-pass">确认新口令</label>
              <input
                id="sec-confirm-pass"
                name="cipher_recovery_confirm"
                type="password"
                className="text-input"
                placeholder="再次输入"
                value={confirmPassphrase}
                onChange={(e) => setConfirmPassphrase(e.target.value)}
                autoComplete="new-password"
              />
            </div>

            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={savedConfirmed}
                onChange={(e) => setSavedConfirmed(e.target.checked)}
              />
              <span>已保存新恢复口令</span>
            </label>

            {error && <div className="inline-error">{error}</div>}

            <button
              type="submit"
              className="btn btn-primary btn-block"
              disabled={submitting}
            >
              {submitting ? '保存中...' : '更新恢复口令'}
            </button>
          </form>

          <div className="divider-line" />

          <div className="version-update-box">
            <div className="version-row">
              <span className="muted-label" style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                <Bell size={13} />
                <span>
                  系统通知：
                  {notifStatus === 'granted'
                    ? '已开启'
                    : notifStatus === 'denied'
                      ? '已被拒绝（请到系统设置开启）'
                      : notifStatus === 'unsupported'
                        ? '当前环境不支持'
                        : '未开启'}
                </span>
              </span>
              {notifStatus === 'granted' ? (
                <button
                  type="button"
                  className="btn btn-secondary btn-xs"
                  onClick={() => void handleTestNotif()}
                >
                  发送测试通知
                </button>
              ) : notifStatus !== 'unsupported' ? (
                <button
                  type="button"
                  className="btn btn-primary btn-xs"
                  onClick={() => void handleRequestNotif()}
                >
                  开启通知
                </button>
              ) : null}
            </div>
          </div>

          <div className="divider-line" />

          <div className="version-update-box">
            <div className="version-row">
              <span className="muted-label">
                当前版本 v{APP_VERSION} (build {APP_BUILD})
              </span>
              <button
                type="button"
                className="btn btn-secondary btn-xs"
                onClick={() => void handleCheckUpdate()}
                disabled={checkingUpdate}
              >
                <RefreshCw size={12} className={checkingUpdate ? 'spin' : ''} />
                <span>{checkingUpdate ? '检查中...' : '检查更新'}</span>
              </button>
            </div>
            {upToDate && (
              <div className="helper-text text-emerald">当前已是最新版本</div>
            )}
            {updateInfo && (
              <div className="update-available-card">
                <div className="update-available-title">
                  发现新版本 v{updateInfo.version} (build {updateInfo.build})
                </div>
                {updateInfo.notes && (
                  <div className="helper-text">{updateInfo.notes}</div>
                )}
                <a
                  href={updateInfo.apk_url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="btn btn-primary btn-xs"
                >
                  <Download size={13} />
                  <span>下载最新 APK</span>
                </a>
              </div>
            )}
          </div>

          <div className="divider-line" />

          <div className="logout-section">
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={clearLocalOnLogout}
                onChange={(e) => setClearLocalOnLogout(e.target.checked)}
              />
              <span>退出时清除本机密钥缓存</span>
            </label>
            <button
              type="button"
              className="btn btn-danger btn-block"
              onClick={handleLogout}
              disabled={loggingOut}
            >
              <LogOut size={15} />
              <span>{loggingOut ? '退出中...' : '退出登录'}</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
