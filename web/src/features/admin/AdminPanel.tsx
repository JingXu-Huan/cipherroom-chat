import { useEffect, useState } from 'react';
import {
  Ban,
  CheckCircle2,
  ClipboardList,
  RefreshCw,
  Search,
  ShieldAlert,
  UserCheck,
  Users,
  X,
} from 'lucide-react';
import { formatErrorMessage } from '../../api/client';
import type { AdminGroupDTO, UserDTO } from '../../api/types';
import { useAdminStore } from '../../stores/useAdminStore';
import { useAuthStore } from '../../stores/useAuthStore';
import { toast } from '../../stores/useToastStore';
import { formatDateTimeFull } from '../../utils/format';

type AdminTab = 'users' | 'groups' | 'audit';

const DURATION_PRESETS: Array<{ label: string; minutes: number }> = [
  { label: '永久封禁', minutes: 0 },
  { label: '1 小时', minutes: 60 },
  { label: '24 小时', minutes: 1440 },
  { label: '7 天', minutes: 10080 },
  { label: '30 天', minutes: 43200 },
];

const AUDIT_ACTION_LABELS: Record<string, { label: string; tone: string }> = {
  ban_user: { label: '封禁用户', tone: 'badge-danger' },
  unban_user: { label: '解封用户', tone: 'badge-emerald' },
  ban_group: { label: '封禁群组', tone: 'badge-danger' },
  unban_group: { label: '解封群组', tone: 'badge-emerald' },
};

export function AdminPanel() {
  const me = useAuthStore((s) => s.user);
  const {
    users,
    usersTotal,
    usersPage,
    usersStatusFilter,
    loadingUsers,
    groups,
    groupsTotal,
    groupsPage,
    groupsStatusFilter,
    loadingGroups,
    auditLogs,
    auditTotal,
    auditPage,
    loadingAudit,
    fetchUsers,
    banUser,
    unbanUser,
    fetchGroups,
    banGroup,
    unbanGroup,
    fetchAuditLogs,
  } = useAdminStore();

  const [tab, setTab] = useState<AdminTab>('users');
  const [userSearch, setUserSearch] = useState('');
  const [groupSearch, setGroupSearch] = useState('');

  // Ban User Modal
  const [banUserTarget, setBanUserTarget] = useState<UserDTO | null>(null);
  const [banReason, setBanReason] = useState('');
  const [banDuration, setBanDuration] = useState<number>(0);
  const [customMinutes, setCustomMinutes] = useState('');
  const [submittingBan, setSubmittingBan] = useState(false);

  // Ban Group Modal
  const [banGroupTarget, setBanGroupTarget] = useState<AdminGroupDTO | null>(null);
  const [banGroupReason, setBanGroupReason] = useState('');

  useEffect(() => {
    if (tab === 'users') {
      void fetchUsers({ page: 1 });
    } else if (tab === 'groups') {
      void fetchGroups({ page: 1 });
    } else {
      void fetchAuditLogs(1);
    }
  }, [tab, fetchUsers, fetchGroups, fetchAuditLogs]);

  if (!me || me.system_role !== 'super_admin') {
    return (
      <div className="admin-panel">
        <div className="inline-error">仅超级管理员有权访问治理控制台。</div>
      </div>
    );
  }

  const handleConfirmBanUser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!banUserTarget) return;
    if (!banReason.trim()) {
      toast.warning('请填写封禁原因以便写入审计日志');
      return;
    }
    const parsedCustom = customMinutes.trim() ? Number(customMinutes.trim()) : 0;
    const duration =
      Number.isFinite(parsedCustom) && parsedCustom > 0 ? parsedCustom : banDuration;

    setSubmittingBan(true);
    try {
      await banUser(banUserTarget.id, banReason.trim(), duration);
      setBanUserTarget(null);
      setBanReason('');
      setBanDuration(0);
      setCustomMinutes('');
    } catch (err: unknown) {
      toast.error(formatErrorMessage(err, '封禁用户失败'));
    } finally {
      setSubmittingBan(false);
    }
  };

  const handleUnbanUser = async (target: UserDTO) => {
    try {
      await unbanUser(target.id, '管理员手动解封');
    } catch (err: unknown) {
      toast.error(formatErrorMessage(err, '解封用户失败'));
    }
  };

  const handleConfirmBanGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!banGroupTarget) return;
    if (!banGroupReason.trim()) {
      toast.warning('请填写封禁群组原因');
      return;
    }
    setSubmittingBan(true);
    try {
      await banGroup(banGroupTarget.id, banGroupReason.trim());
      setBanGroupTarget(null);
      setBanGroupReason('');
    } catch (err: unknown) {
      toast.error(formatErrorMessage(err, '封禁群组失败'));
    } finally {
      setSubmittingBan(false);
    }
  };

  const handleUnbanGroup = async (target: AdminGroupDTO) => {
    try {
      await unbanGroup(target.id, '管理员手动解封');
    } catch (err: unknown) {
      toast.error(formatErrorMessage(err, '解封群组失败'));
    }
  };

  const totalUserPages = Math.max(1, Math.ceil(usersTotal / 20));
  const totalGroupPages = Math.max(1, Math.ceil(groupsTotal / 20));
  const totalAuditPages = Math.max(1, Math.ceil(auditTotal / 50));

  return (
    <div className="admin-panel">
      <div className="admin-header">
        <div className="modal-title-row">
          <ShieldAlert size={20} className="text-amber" />
          <div>
            <h2>管理控制台</h2>
          </div>
        </div>

        <div className="segmented-tabs admin-tabs">
          <button
            type="button"
            className={`seg-tab${tab === 'users' ? ' active' : ''}`}
            onClick={() => setTab('users')}
          >
            <UserCheck size={15} />
            <span>用户治理 ({usersTotal})</span>
          </button>
          <button
            type="button"
            className={`seg-tab${tab === 'groups' ? ' active' : ''}`}
            onClick={() => setTab('groups')}
          >
            <Users size={15} />
            <span>群组治理 ({groupsTotal})</span>
          </button>
          <button
            type="button"
            className={`seg-tab${tab === 'audit' ? ' active' : ''}`}
            onClick={() => setTab('audit')}
          >
            <ClipboardList size={15} />
            <span>审计日志</span>
          </button>
        </div>
      </div>

      {/* Users Tab */}
      {tab === 'users' && (
        <div className="admin-section">
          <div className="admin-toolbar">
            <form
              className="admin-search-form"
              onSubmit={(e) => {
                e.preventDefault();
                void fetchUsers({ q: userSearch, page: 1 });
              }}
            >
              <div className="search-box">
                <Search size={15} className="search-icon" />
                <input
                  type="text"
                  className="search-input"
                  placeholder="搜索用户名或昵称..."
                  value={userSearch}
                  onChange={(e) => setUserSearch(e.target.value)}
                />
              </div>
              <button type="submit" className="btn btn-secondary btn-sm">
                搜索
              </button>
            </form>

            <div className="admin-filters">
              <select
                className="text-input input-sm"
                value={usersStatusFilter}
                onChange={(e) =>
                  void fetchUsers({
                    status: e.target.value as '' | 'active' | 'banned',
                    page: 1,
                  })
                }
              >
                <option value="">全部状态</option>
                <option value="active">正常</option>
                <option value="banned">已封禁</option>
              </select>
              <button
                type="button"
                className="icon-btn"
                onClick={() => void fetchUsers()}
                title="刷新列表"
              >
                <RefreshCw size={16} className={loadingUsers ? 'spin' : undefined} />
              </button>
            </div>
          </div>

          <div className="admin-table-wrap">
            <table className="admin-table">
              <thead>
                <tr>
                  <th>用户</th>
                  <th>系统角色</th>
                  <th>密钥状态</th>
                  <th>状态 / 封禁详情</th>
                  <th>注册时间</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                {loadingUsers && users.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="table-empty">
                      正在加载用户列表...
                    </td>
                  </tr>
                ) : users.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="table-empty">
                      未找到符合条件的用户
                    </td>
                  </tr>
                ) : (
                  users.map((u) => {
                    const isSelf = u.id === me.id;
                    return (
                      <tr key={u.id}>
                        <td>
                          <div className="table-primary">
                            {u.display_name || u.username}
                            {isSelf && <span className="muted-inline"> (我)</span>}
                          </div>
                          <div className="table-sub">@{u.username}</div>
                        </td>
                        <td>
                          <span
                            className={`badge ${
                              u.system_role === 'super_admin'
                                ? 'badge-amber'
                                : 'badge-muted'
                            }`}
                          >
                            {u.system_role === 'super_admin' ? '超级管理员' : '普通用户'}
                          </span>
                        </td>
                        <td>
                          <span
                            className={`badge ${
                              u.key_initialized ? 'badge-emerald' : 'badge-muted'
                            }`}
                          >
                            {u.key_initialized ? '已初始化' : '未初始化'}
                          </span>
                        </td>
                        <td>
                          {u.status === 'banned' ? (
                            <div className="ban-cell">
                              <span className="badge badge-danger">已封禁</span>
                              <span className="table-sub">
                                {u.ban_reason || '无原因说明'} ·{' '}
                                {u.banned_until_ms
                                  ? `至 ${formatDateTimeFull(u.banned_until_ms)}`
                                  : '永久'}
                              </span>
                            </div>
                          ) : (
                            <span className="badge badge-emerald">正常</span>
                          )}
                        </td>
                        <td className="mono-cell">
                          {formatDateTimeFull(u.created_at_ms)}
                        </td>
                        <td>
                          {isSelf ? (
                            <span className="muted-inline">不可操作自身</span>
                          ) : u.status === 'banned' ? (
                            <button
                              type="button"
                              className="btn btn-secondary btn-xs"
                              onClick={() => void handleUnbanUser(u)}
                            >
                              <CheckCircle2 size={13} />
                              <span>解封</span>
                            </button>
                          ) : (
                            <button
                              type="button"
                              className="btn btn-danger btn-xs"
                              onClick={() => {
                                setBanUserTarget(u);
                                setBanReason('');
                                setBanDuration(0);
                                setCustomMinutes('');
                              }}
                            >
                              <Ban size={13} />
                              <span>封禁</span>
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          <div className="pagination-bar">
            <span>
              第 {usersPage} / {totalUserPages} 页 · 共 {usersTotal} 位用户
            </span>
            <div className="pagination-btns">
              <button
                type="button"
                className="btn btn-secondary btn-xs"
                disabled={usersPage <= 1 || loadingUsers}
                onClick={() => void fetchUsers({ page: usersPage - 1 })}
              >
                上一页
              </button>
              <button
                type="button"
                className="btn btn-secondary btn-xs"
                disabled={usersPage >= totalUserPages || loadingUsers}
                onClick={() => void fetchUsers({ page: usersPage + 1 })}
              >
                下一页
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Groups Tab */}
      {tab === 'groups' && (
        <div className="admin-section">
          <div className="admin-toolbar">
            <form
              className="admin-search-form"
              onSubmit={(e) => {
                e.preventDefault();
                void fetchGroups({ q: groupSearch, page: 1 });
              }}
            >
              <div className="search-box">
                <Search size={15} className="search-icon" />
                <input
                  type="text"
                  className="search-input"
                  placeholder="搜索群名称或群组 ID..."
                  value={groupSearch}
                  onChange={(e) => setGroupSearch(e.target.value)}
                />
              </div>
              <button type="submit" className="btn btn-secondary btn-sm">
                搜索
              </button>
            </form>

            <div className="admin-filters">
              <select
                className="text-input input-sm"
                value={groupsStatusFilter}
                onChange={(e) =>
                  void fetchGroups({
                    status: e.target.value as '' | 'active' | 'banned' | 'disbanded',
                    page: 1,
                  })
                }
              >
                <option value="">全部状态</option>
                <option value="active">正常</option>
                <option value="banned">已封禁</option>
                <option value="disbanded">已解散</option>
              </select>
              <button
                type="button"
                className="icon-btn"
                onClick={() => void fetchGroups()}
                title="刷新列表"
              >
                <RefreshCw size={16} className={loadingGroups ? 'spin' : undefined} />
              </button>
            </div>
          </div>

          <div className="admin-table-wrap">
            <table className="admin-table">
              <thead>
                <tr>
                  <th>群组名称 / ID</th>
                  <th>群主</th>
                  <th>成员数</th>
                  <th>状态 / 封禁原因</th>
                  <th>创建时间</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                {loadingGroups && groups.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="table-empty">
                      正在加载群组列表...
                    </td>
                  </tr>
                ) : groups.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="table-empty">
                      未找到符合条件的群组
                    </td>
                  </tr>
                ) : (
                  groups.map((g) => (
                    <tr key={g.id}>
                      <td>
                        <div className="table-primary">{g.name}</div>
                        <div className="table-sub mono-text">{g.id}</div>
                      </td>
                      <td>@{g.owner_username}</td>
                      <td>{g.member_count} 人</td>
                      <td>
                        {g.status === 'banned' ? (
                          <div className="ban-cell">
                            <span className="badge badge-danger">已封禁</span>
                            <span className="table-sub">
                              {g.ban_reason || '无原因说明'}
                            </span>
                          </div>
                        ) : g.status === 'disbanded' ? (
                          <span className="badge badge-muted">已解散</span>
                        ) : (
                          <span className="badge badge-emerald">正常</span>
                        )}
                      </td>
                      <td className="mono-cell">
                        {formatDateTimeFull(g.created_at_ms)}
                      </td>
                      <td>
                        {g.status === 'disbanded' ? (
                          <span className="muted-inline">已解散</span>
                        ) : g.status === 'banned' ? (
                          <button
                            type="button"
                            className="btn btn-secondary btn-xs"
                            onClick={() => void handleUnbanGroup(g)}
                          >
                            <CheckCircle2 size={13} />
                            <span>解封群组</span>
                          </button>
                        ) : (
                          <button
                            type="button"
                            className="btn btn-danger btn-xs"
                            onClick={() => {
                              setBanGroupTarget(g);
                              setBanGroupReason('');
                            }}
                          >
                            <Ban size={13} />
                            <span>封禁群组</span>
                          </button>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          <div className="pagination-bar">
            <span>
              第 {groupsPage} / {totalGroupPages} 页 · 共 {groupsTotal} 个群组
            </span>
            <div className="pagination-btns">
              <button
                type="button"
                className="btn btn-secondary btn-xs"
                disabled={groupsPage <= 1 || loadingGroups}
                onClick={() => void fetchGroups({ page: groupsPage - 1 })}
              >
                上一页
              </button>
              <button
                type="button"
                className="btn btn-secondary btn-xs"
                disabled={groupsPage >= totalGroupPages || loadingGroups}
                onClick={() => void fetchGroups({ page: groupsPage + 1 })}
              >
                下一页
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Audit Logs Tab */}
      {tab === 'audit' && (
        <div className="admin-section">
          <div className="admin-toolbar">
            <span className="helper-text">
              所有封禁与解封治理操作均按时间倒序永久归档（只读）
            </span>
            <button
              type="button"
              className="icon-btn"
              onClick={() => void fetchAuditLogs()}
              title="刷新日志"
            >
              <RefreshCw size={16} className={loadingAudit ? 'spin' : undefined} />
            </button>
          </div>

          <div className="audit-timeline">
            {loadingAudit && auditLogs.length === 0 ? (
              <div className="empty-list-hint">正在加载审计日志...</div>
            ) : auditLogs.length === 0 ? (
              <div className="empty-list-hint">暂无治理审计记录</div>
            ) : (
              auditLogs.map((log) => {
                const meta = AUDIT_ACTION_LABELS[log.action] ?? {
                  label: log.action,
                  tone: 'badge-muted',
                };
                return (
                  <div key={log.id} className="audit-item">
                    <div className="audit-item-top">
                      <span className={`badge ${meta.tone}`}>{meta.label}</span>
                      <span className="audit-actor">操作者：@{log.admin_username}</span>
                      <span className="audit-time">
                        {formatDateTimeFull(log.created_at_ms)}
                      </span>
                    </div>
                    <div className="audit-item-body">
                      <span>
                        目标 ({log.target_type === 'user' ? '用户' : '群组'})：
                        <code className="mono-inline">{log.target_id}</code>
                      </span>
                      {log.reason && (
                        <span className="audit-reason">原因：{log.reason}</span>
                      )}
                    </div>
                  </div>
                );
              })
            )}
          </div>

          <div className="pagination-bar">
            <span>
              第 {auditPage} / {totalAuditPages} 页 · 共 {auditTotal} 条记录
            </span>
            <div className="pagination-btns">
              <button
                type="button"
                className="btn btn-secondary btn-xs"
                disabled={auditPage <= 1 || loadingAudit}
                onClick={() => void fetchAuditLogs(auditPage - 1)}
              >
                上一页
              </button>
              <button
                type="button"
                className="btn btn-secondary btn-xs"
                disabled={auditPage >= totalAuditPages || loadingAudit}
                onClick={() => void fetchAuditLogs(auditPage + 1)}
              >
                下一页
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Ban User Modal */}
      {banUserTarget && (
        <div className="modal-backdrop" onClick={() => setBanUserTarget(null)}>
          <div
            className="modal-card modal-sm"
            role="dialog"
            aria-modal="true"
            aria-label="封禁用户确认"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <div className="modal-title-row">
                <Ban size={19} className="text-rose" />
                <h3>封禁用户 @{banUserTarget.username}</h3>
              </div>
              <button
                type="button"
                className="icon-btn"
                onClick={() => setBanUserTarget(null)}
              >
                <X size={18} />
              </button>
            </div>

            <form className="modal-body" onSubmit={handleConfirmBanUser}>
              <div className="field-group">
                <label htmlFor="ban-user-reason">封禁原因</label>
                <textarea
                  id="ban-user-reason"
                  className="text-input"
                  rows={2}
                  placeholder="请输入原因"
                  value={banReason}
                  onChange={(e) => setBanReason(e.target.value)}
                  disabled={submittingBan}
                />
              </div>

              <div className="field-group">
                <label>封禁时长</label>
                <div className="preset-pills">
                  {DURATION_PRESETS.map((p) => (
                    <button
                      key={p.label}
                      type="button"
                      className={`preset-pill${
                        !customMinutes && banDuration === p.minutes ? ' active' : ''
                      }`}
                      onClick={() => {
                        setBanDuration(p.minutes);
                        setCustomMinutes('');
                      }}
                    >
                      {p.label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="field-group">
                <label htmlFor="ban-custom-min">自定义时长（分钟，留空则使用上方选项）</label>
                <input
                  id="ban-custom-min"
                  type="number"
                  min={1}
                  className="text-input"
                  placeholder="例如：120"
                  value={customMinutes}
                  onChange={(e) => setCustomMinutes(e.target.value)}
                  disabled={submittingBan}
                />
              </div>

              <div className="modal-actions-row">
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => setBanUserTarget(null)}
                  disabled={submittingBan}
                >
                  取消
                </button>
                <button
                  type="submit"
                  className="btn btn-danger"
                  disabled={submittingBan}
                >
                  {submittingBan ? '封禁执行中...' : '确认即时封禁'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Ban Group Modal */}
      {banGroupTarget && (
        <div className="modal-backdrop" onClick={() => setBanGroupTarget(null)}>
          <div
            className="modal-card modal-sm"
            role="dialog"
            aria-modal="true"
            aria-label="封禁群组确认"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <div className="modal-title-row">
                <Ban size={19} className="text-rose" />
                <h3>封禁群组「{banGroupTarget.name}」</h3>
              </div>
              <button
                type="button"
                className="icon-btn"
                onClick={() => setBanGroupTarget(null)}
              >
                <X size={18} />
              </button>
            </div>

            <form className="modal-body" onSubmit={handleConfirmBanGroup}>
              <div className="field-group">
                <label htmlFor="ban-grp-reason">封禁原因</label>
                <textarea
                  id="ban-grp-reason"
                  className="text-input"
                  rows={2}
                  placeholder="请输入群组封禁原因"
                  value={banGroupReason}
                  onChange={(e) => setBanGroupReason(e.target.value)}
                  disabled={submittingBan}
                />
              </div>

              <div className="modal-actions-row">
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => setBanGroupTarget(null)}
                  disabled={submittingBan}
                >
                  取消
                </button>
                <button
                  type="submit"
                  className="btn btn-danger"
                  disabled={submittingBan}
                >
                  {submittingBan ? '封禁执行中...' : '确认封禁群组'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
