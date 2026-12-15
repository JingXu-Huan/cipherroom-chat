import { useCallback, useEffect, useState } from 'react';
import {
  AlertOctagon,
  Lock,
  RefreshCw,
  ShieldCheck,
  UserPlus,
} from 'lucide-react';
import { apiClient, formatErrorMessage } from '../../api/client';
import type { ChallengeDTO } from '../../api/types';
import { useAuthStore } from '../../stores/useAuthStore';
import { formatDateTimeFull } from '../../utils/format';

type AuthMode = 'login' | 'register';

export function AuthPage() {
  const login = useAuthStore((s) => s.login);
  const register = useAuthStore((s) => s.register);
  const bannedNotice = useAuthStore((s) => s.bannedNotice);
  const clearBannedNotice = useAuthStore((s) => s.clearBannedNotice);

  const [mode, setMode] = useState<AuthMode>('login');
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [websiteHoneypot, setWebsiteHoneypot] = useState('');

  const [challenge, setChallenge] = useState<ChallengeDTO | null>(null);
  const [loadingChallenge, setLoadingChallenge] = useState(false);
  const [captchaAnswer, setCaptchaAnswer] = useState('');
  const [loginNeedsChallenge, setLoginNeedsChallenge] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [stageMessage, setStageMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const fetchChallenge = useCallback(async () => {
    setLoadingChallenge(true);
    try {
      const dto = await apiClient.getChallenge();
      setChallenge(dto);
      setCaptchaAnswer('');
    } catch (err: unknown) {
      setError(formatErrorMessage(err, '获取图形验证码失败'));
    } finally {
      setLoadingChallenge(false);
    }
  }, []);

  useEffect(() => {
    if (mode === 'register' || loginNeedsChallenge) {
      void fetchChallenge();
    }
  }, [mode, loginNeedsChallenge, fetchChallenge]);

  const handleSwitchMode = (next: AuthMode) => {
    setMode(next);
    setError(null);
    setStageMessage(null);
    setCaptchaAnswer('');
    if (next === 'login') {
      setLoginNeedsChallenge(false);
      setChallenge(null);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    clearBannedNotice();

    const cleanUser = username.trim();
    if (!cleanUser) {
      setError('请输入用户名');
      return;
    }
    if (mode === 'register') {
      if (!/^[a-zA-Z0-9_-]{3,32}$/.test(cleanUser)) {
        setError('用户名需为 3~32 位字母、数字、下划线或连字符');
        return;
      }
      if (password.length < 8 || password.length > 128) {
        setError('登录密码长度需在 8~128 个字符之间');
        return;
      }
      if (password !== confirmPassword) {
        setError('两次输入的登录密码不一致');
        return;
      }
      if (!challenge) {
        setError('请等待验证码加载完成');
        return;
      }
      if (!captchaAnswer.trim()) {
        setError('请输入图形验证码结果');
        return;
      }

      setSubmitting(true);
      try {
        await register({
          username: cleanUser,
          displayName: displayName.trim() || cleanUser,
          password,
          challengeId: challenge.challenge_id,
          captchaAnswer,
          powSeed: challenge.pow_seed,
          powDifficulty: challenge.pow_difficulty,
          website: websiteHoneypot,
          onStageChange: setStageMessage,
        });
      } catch (err: unknown) {
        setError(formatErrorMessage(err, '注册失败'));
        void fetchChallenge();
      } finally {
        setSubmitting(false);
        setStageMessage(null);
      }
      return;
    }

    // Login flow
    if (!password) {
      setError('请输入登录密码');
      return;
    }
    if (loginNeedsChallenge) {
      if (!challenge) {
        setError('请先刷新图形验证码');
        return;
      }
      if (!captchaAnswer.trim()) {
        setError('请输入图形验证码结果');
        return;
      }
    }

    setSubmitting(true);
    try {
      const result = await login({
        username: cleanUser,
        password,
        challengeId: loginNeedsChallenge ? challenge?.challenge_id : undefined,
        captchaAnswer: loginNeedsChallenge ? captchaAnswer : undefined,
        powSeed: loginNeedsChallenge ? challenge?.pow_seed : undefined,
        powDifficulty: loginNeedsChallenge ? challenge?.pow_difficulty : undefined,
        onStageChange: setStageMessage,
      });

      if (!result.ok) {
        if (result.challengeRequired) {
          setLoginNeedsChallenge(true);
          setError(result.error ?? '请完成图形验证码后重新登录');
          void fetchChallenge();
        } else {
          setError(result.error ?? '登录失败');
          if (loginNeedsChallenge) {
            void fetchChallenge();
          }
        }
      }
    } finally {
      setSubmitting(false);
      setStageMessage(null);
    }
  };

  const showChallenge = mode === 'register' || loginNeedsChallenge;

  return (
    <div className="auth-shell">
      <div className="auth-card">
        <div className="auth-brand">
          <div className="brand-mark">
            <ShieldCheck size={24} />
          </div>
          <div>
            <h1>CipherRoom</h1>
            <p>端到端加密聊天</p>
          </div>
        </div>

        {bannedNotice && (
          <div className="banned-banner" role="alert">
            <AlertOctagon size={18} />
            <div className="banned-banner-content">
              <div className="banned-banner-title">账号已被封禁</div>
              <div className="banned-banner-reason">原因：{bannedNotice.reason}</div>
              <div className="banned-banner-until">
                解封时间：
                {bannedNotice.bannedUntilMs
                  ? formatDateTimeFull(bannedNotice.bannedUntilMs)
                  : '永久封禁'}
              </div>
            </div>
          </div>
        )}

        <div className="auth-tabs" role="tablist">
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'login'}
            className={`auth-tab${mode === 'login' ? ' active' : ''}`}
            onClick={() => handleSwitchMode('login')}
            disabled={submitting}
          >
            账号登录
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'register'}
            className={`auth-tab${mode === 'register' ? ' active' : ''}`}
            onClick={() => handleSwitchMode('register')}
            disabled={submitting}
          >
            注册新账号
          </button>
        </div>

        <form className="auth-form" onSubmit={handleSubmit}>
          <div className="field-group">
            <label htmlFor="auth-username">用户名</label>
            <input
              id="auth-username"
              type="text"
              className="text-input"
              placeholder={
                mode === 'register'
                  ? '3~32位字母、数字、_ 或 -'
                  : '请输入用户名'
              }
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoComplete="username"
              disabled={submitting}
            />
          </div>

          {mode === 'register' && (
            <div className="field-group">
              <label htmlFor="auth-displayname">显示昵称（选填）</label>
              <input
                id="auth-displayname"
                type="text"
                className="text-input"
                placeholder="例如：张明 · 研发部"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                maxLength={40}
                disabled={submitting}
              />
            </div>
          )}

          <div className="field-group">
            <label htmlFor="auth-password">登录密码</label>
            <input
              id="auth-password"
              type="password"
              className="text-input"
              placeholder={mode === 'register' ? '至少 8 位字符' : '请输入登录密码'}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete={mode === 'register' ? 'new-password' : 'current-password'}
              disabled={submitting}
            />
          </div>

          {mode === 'register' && (
            <div className="field-group">
              <label htmlFor="auth-confirm">确认登录密码</label>
              <input
                id="auth-confirm"
                type="password"
                className="text-input"
                placeholder="再次输入登录密码"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                autoComplete="new-password"
                disabled={submitting}
              />
            </div>
          )}

          {/* Honeypot field for anti-crawl protection */}
          {mode === 'register' && (
            <div className="honeypot-field" aria-hidden="true">
              <label htmlFor="auth-website">Website</label>
              <input
                id="auth-website"
                name="website"
                type="text"
                tabIndex={-1}
                autoComplete="off"
                value={websiteHoneypot}
                onChange={(e) => setWebsiteHoneypot(e.target.value)}
              />
            </div>
          )}

          {showChallenge && (
            <div className="captcha-panel">
              <div className="captcha-header">
                <label htmlFor="auth-captcha">验证码</label>
              </div>
              <div className="captcha-row">
                <button
                  type="button"
                  className="captcha-image-btn"
                  onClick={() => void fetchChallenge()}
                  title="点击刷新验证码"
                  disabled={loadingChallenge || submitting}
                >
                  {challenge?.svg_data_url ? (
                    <img
                      src={challenge.svg_data_url}
                      alt="图形验证码，点击可刷新"
                      className="captcha-svg-img"
                    />
                  ) : (
                    <span className="captcha-loading">加载验证码...</span>
                  )}
                </button>
                <button
                  type="button"
                  className="icon-btn"
                  onClick={() => void fetchChallenge()}
                  disabled={loadingChallenge || submitting}
                  aria-label="刷新验证码"
                  title="刷新验证码"
                >
                  <RefreshCw
                    size={16}
                    className={loadingChallenge ? 'spin' : undefined}
                  />
                </button>
              </div>
              <input
                id="auth-captcha"
                type="text"
                className="text-input"
                placeholder="输入图中验证码结果"
                value={captchaAnswer}
                onChange={(e) => setCaptchaAnswer(e.target.value)}
                autoComplete="off"
                disabled={submitting}
              />
            </div>
          )}

          {stageMessage && (
            <div className="stage-progress">
              <span className="spinner-dot" />
              <span>{stageMessage}</span>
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
            {mode === 'register' ? (
              <>
                <UserPlus size={16} />
                <span>{submitting ? '注册中...' : '注册'}</span>
              </>
            ) : (
              <>
                <Lock size={16} />
                <span>{submitting ? '登录中...' : '登录'}</span>
              </>
            )}
          </button>
        </form>
      </div>
    </div>
  );
}
