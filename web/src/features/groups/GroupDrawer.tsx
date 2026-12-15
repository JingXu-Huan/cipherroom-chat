import { useEffect, useMemo, useState } from 'react';
import {
  ArrowRightLeft,
  Ban,
  Check,
  Copy,
  Crown,
  KeyRound,
  LogOut,
  RefreshCw,
  Shield,
  Trash2,
  UserMinus,
  UserPlus,
  Users,
  X,
} from 'lucide-react';
import { formatErrorMessage } from '../../api/client';
import type { GroupJoinPolicy } from '../../api/types';
import { Avatar } from '../../components/Avatar';
import { useAuthStore } from '../../stores/useAuthStore';
import { useChatStore } from '../../stores/useChatStore';
import { toast } from '../../stores/useToastStore';
import { copyToClipboard, formatTimeShort } from '../../utils/format';

interface GroupDrawerProps {
  groupId: string;
  onClose: () => void;
}

const POLICY_LABELS: Record<GroupJoinPolicy, string> = {
  open: '自由加入',
  approval: '需要审批',
  invite_only: '仅限邀请',
};

export function GroupDrawer({ groupId, onClose }: GroupDrawerProps) {
  const me = useAuthStore((s) => s.user);
  const group = useChatStore((s) => s.groupDetails[groupId]);
  const joinRequests = useChatStore((s) => s.groupJoinRequests[groupId] ?? []);
  const friends = useChatStore((s) => s.friends);
  const rotating = useChatStore((s) => Boolean(s.rotatingGroups[groupId]));

  const loadGroupDetail = useChatStore((s) => s.loadGroupDetail);
  const loadGroupJoinRequests = useChatStore((s) => s.loadGroupJoinRequests);
  const updateGroupInfo = useChatStore((s) => s.updateGroupInfo);
  const reviewJoinRequest = useChatStore((s) => s.reviewJoinRequest);
  const inviteToGroup = useChatStore((s) => s.inviteToGroup);
  const updateMemberRole = useChatStore((s) => s.updateMemberRole);
  const removeOrLeaveGroup = useChatStore((s) => s.removeOrLeaveGroup);
  const transferOwner = useChatStore((s) => s.transferOwner);
  const disbandGroup = useChatStore((s) => s.disbandGroup);
  const rotateGroupKey = useChatStore((s) => s.rotateGroupKey);

  const [loading, setLoading] = useState(false);
  const [copiedId, setCopiedId] = useState(false);

  // Edit form
  const [editing, setEditing] = useState(false);
  const [editName, setEditName] = useState('');
  const [editDesc, setEditDesc] = useState('');
  const [editPolicy, setEditPolicy] = useState<GroupJoinPolicy>('approval');
  const [savingEdit, setSavingEdit] = useState(false);

  // Invite friends
  const [showInvite, setShowInvite] = useState(false);
  const [inviteSelected, setInviteSelected] = useState<string[]>([]);
  const [inviting, setInviting] = useState(false);

  // Confirmations
  const [confirmDisband, setConfirmDisband] = useState(false);
  const [confirmTransferId, setConfirmTransferId] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);

  const myMember = useMemo(
    () => group?.members.find((m) => m.user_id === me?.id) ?? null,
    [group, me]
  );
  const isOwner = myMember?.role === 'owner';
  const isAdmin = myMember?.role === 'admin';
  const canManage = isOwner || isAdmin;
  const isBanned = group?.status === 'banned';
  const isDisbanded = group?.status === 'disbanded';
  const isWritable = !isBanned && !isDisbanded;

  useEffect(() => {
    let active = true;
    setLoading(true);
    loadGroupDetail(groupId)
      .then((detail) => {
        if (!active) return;
        setEditName(detail.name);
        setEditDesc(detail.description);
        setEditPolicy(detail.join_policy);
        const myRole = detail.members.find((m) => m.user_id === me?.id)?.role;
        if (myRole === 'owner' || myRole === 'admin') {
          void loadGroupJoinRequests(groupId).catch(() => {
            // ignore
          });
        }
      })
      .catch((err: unknown) => {
        if (active) toast.error(formatErrorMessage(err, '加载群组详情失败'));
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [groupId, me?.id, loadGroupDetail, loadGroupJoinRequests]);

  const invitableFriends = useMemo(() => {
    if (!group) return [];
    const memberSet = new Set(group.members.map((m) => m.user_id));
    return friends.filter(
      (f) => f.status === 'active' && !memberSet.has(f.user_id)
    );
  }, [friends, group]);

  const pendingJoinReqs = useMemo(
    () => joinRequests.filter((r) => r.status === 'pending'),
    [joinRequests]
  );

  const handleCopyGroupId = async () => {
    const ok = await copyToClipboard(groupId);
    if (ok) {
      setCopiedId(true);
      toast.success('群组 ID 已复制，可分享给内部成员申请入群');
      setTimeout(() => setCopiedId(false), 2000);
    }
  };

  const handleSaveEdit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editName.trim() || editName.trim().length < 2) {
      toast.warning('群名称至少需要 2 个字符');
      return;
    }
    setSavingEdit(true);
    try {
      await updateGroupInfo(groupId, {
        name: editName.trim(),
        description: editDesc.trim(),
        join_policy: editPolicy,
      });
      setEditing(false);
    } catch (err: unknown) {
      toast.error(formatErrorMessage(err, '更新群资料失败'));
    } finally {
      setSavingEdit(false);
    }
  };

  const handleInvite = async () => {
    if (inviteSelected.length === 0) return;
    setInviting(true);
    try {
      await inviteToGroup(groupId, inviteSelected);
      setInviteSelected([]);
      setShowInvite(false);
    } catch (err: unknown) {
      toast.error(formatErrorMessage(err, '邀请好友入群失败'));
    } finally {
      setInviting(false);
    }
  };

  const handleRotate = async () => {
    try {
      const res = await rotateGroupKey(groupId);
      toast.success(`群密钥已成功轮换至 Epoch #${res.epoch}`);
    } catch (err: unknown) {
      toast.error(formatErrorMessage(err, '手动轮换群密钥失败'));
    }
  };

  const handleReview = async (reqId: string, action: 'accept' | 'reject') => {
    setBusyAction(reqId);
    try {
      await reviewJoinRequest(groupId, reqId, action);
    } catch (err: unknown) {
      toast.error(formatErrorMessage(err, '审批入群申请失败'));
    } finally {
      setBusyAction(null);
    }
  };

  const handleRoleToggle = async (userId: string, nextRole: 'admin' | 'member') => {
    setBusyAction(userId);
    try {
      await updateMemberRole(groupId, userId, nextRole);
    } catch (err: unknown) {
      toast.error(formatErrorMessage(err, '调整成员角色失败'));
    } finally {
      setBusyAction(null);
    }
  };

  const handleKickOrLeave = async (userId: string) => {
    setBusyAction(userId);
    try {
      await removeOrLeaveGroup(groupId, userId);
      if (userId === me?.id) {
        onClose();
      }
    } catch (err: unknown) {
      toast.error(formatErrorMessage(err, '操作失败'));
    } finally {
      setBusyAction(null);
    }
  };

  const handleTransfer = async (newOwnerId: string) => {
    setBusyAction(newOwnerId);
    try {
      await transferOwner(groupId, newOwnerId);
      setConfirmTransferId(null);
    } catch (err: unknown) {
      toast.error(formatErrorMessage(err, '转让群主失败'));
    } finally {
      setBusyAction(null);
    }
  };

  const handleDisband = async () => {
    setBusyAction('disband');
    try {
      await disbandGroup(groupId);
      onClose();
    } catch (err: unknown) {
      toast.error(formatErrorMessage(err, '解散群组失败'));
    } finally {
      setBusyAction(null);
    }
  };

  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <aside
        className="drawer-panel"
        role="dialog"
        aria-modal="true"
        aria-label="群组信息与成员管理"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="drawer-header">
          <div className="modal-title-row">
            <Users size={18} className="text-blue" />
            <h3>群组信息</h3>
          </div>
          <button
            type="button"
            className="icon-btn"
            onClick={onClose}
            aria-label="关闭抽屉"
          >
            <X size={18} />
          </button>
        </div>

        <div className="drawer-body">
          {loading && !group ? (
            <div className="modal-loading">正在加载群组详情...</div>
          ) : !group ? (
            <div className="inline-error">无法获取群组信息</div>
          ) : (
            <>
              {isBanned && (
                <div className="danger-callout">
                  <Ban size={18} />
                  <div>
                    <div className="danger-callout-title">群组已被超级管理员封禁</div>
                    <p>原因：{group.ban_reason || '违反管理规范'}。当前仅支持只读查看或主动退出群组。</p>
                  </div>
                </div>
              )}

              {/* Basic Info */}
              <section className="drawer-section">
                <div className="drawer-group-hero">
                  <Avatar
                    name={group.name}
                    seed={group.id}
                    size="lg"
                    isGroup
                    banned={isBanned}
                  />
                  <div className="drawer-group-hero-info">
                    <h4>{group.name}</h4>
                    <div className="drawer-tags">
                      <span className="badge badge-blue">
                        {POLICY_LABELS[group.join_policy]}
                      </span>
                      <span className="badge badge-muted">
                        {group.members.length} / {group.max_members} 人
                      </span>
                    </div>
                  </div>
                </div>

                {group.description && (
                  <p className="group-desc-text">{group.description}</p>
                )}

                <div className="security-pub-box">
                  <div className="muted-label">群组 ID</div>
                  <div className="copy-line">
                    <code className="mono-truncate">{group.id}</code>
                    <button
                      type="button"
                      className="btn-ghost-sm"
                      onClick={() => void handleCopyGroupId()}
                    >
                      {copiedId ? <Check size={14} /> : <Copy size={14} />}
                    </button>
                  </div>
                </div>

                {canManage && isWritable && !editing && (
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm btn-block"
                    onClick={() => {
                      setEditName(group.name);
                      setEditDesc(group.description);
                      setEditPolicy(group.join_policy);
                      setEditing(true);
                    }}
                  >
                    编辑群名称、简介与入群策略
                  </button>
                )}

                {editing && (
                  <form className="sub-form" onSubmit={handleSaveEdit}>
                    <div className="field-group">
                      <label htmlFor="eg-name">群名称</label>
                      <input
                        id="eg-name"
                        type="text"
                        className="text-input"
                        maxLength={40}
                        value={editName}
                        onChange={(e) => setEditName(e.target.value)}
                      />
                    </div>
                    <div className="field-group">
                      <label htmlFor="eg-desc">群简介</label>
                      <textarea
                        id="eg-desc"
                        className="text-input"
                        rows={2}
                        maxLength={200}
                        value={editDesc}
                        onChange={(e) => setEditDesc(e.target.value)}
                      />
                    </div>
                    <div className="field-group">
                      <label htmlFor="eg-policy">入群策略</label>
                      <select
                        id="eg-policy"
                        className="text-input"
                        value={editPolicy}
                        onChange={(e) =>
                          setEditPolicy(e.target.value as GroupJoinPolicy)
                        }
                      >
                        <option value="approval">需要审批</option>
                        <option value="open">自由加入</option>
                        <option value="invite_only">仅限邀请</option>
                      </select>
                    </div>
                    <div className="modal-actions-row">
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm"
                        onClick={() => setEditing(false)}
                      >
                        取消
                      </button>
                      <button
                        type="submit"
                        className="btn btn-primary btn-sm"
                        disabled={savingEdit}
                      >
                        {savingEdit ? '保存中...' : '保存修改'}
                      </button>
                    </div>
                  </form>
                )}
              </section>

              {/* Group Key Epoch */}
              <section className="drawer-section">
                <div className="section-title-row">
                  <div className="section-title">
                    <KeyRound size={15} className="text-blue" />
                    <span>群密钥</span>
                  </div>
                  <span
                    className={`badge ${
                      group.needs_key_rotation ? 'badge-amber' : 'badge-emerald'
                    }`}
                  >
                    v{group.current_key_epoch}
                  </span>
                </div>
                {isWritable && (
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm btn-block"
                    onClick={() => void handleRotate()}
                    disabled={rotating}
                  >
                    <RefreshCw size={14} className={rotating ? 'spin' : undefined} />
                    <span>{rotating ? '更新中...' : '轮换群密钥'}</span>
                  </button>
                )}
              </section>

              {/* Pending Join Requests (Owner/Admin) */}
              {canManage && isWritable && pendingJoinReqs.length > 0 && (
                <section className="drawer-section">
                  <div className="section-title">
                    <span>待审批入群申请 ({pendingJoinReqs.length})</span>
                  </div>
                  <div className="req-list">
                    {pendingJoinReqs.map((req) => (
                      <div key={req.id} className="req-row">
                        <Avatar
                          name={req.display_name || req.username}
                          seed={req.user_id}
                          size="sm"
                        />
                        <div className="req-info">
                          <div className="req-name">
                            {req.display_name || req.username}
                          </div>
                          <div className="req-sub">
                            @{req.username} · {formatTimeShort(req.created_at_ms)}
                          </div>
                          {req.note && <div className="req-note">附言：{req.note}</div>}
                        </div>
                        <div className="req-actions">
                          <button
                            type="button"
                            className="btn btn-primary btn-xs"
                            onClick={() => void handleReview(req.id, 'accept')}
                            disabled={busyAction === req.id}
                          >
                            同意
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost btn-xs"
                            onClick={() => void handleReview(req.id, 'reject')}
                            disabled={busyAction === req.id}
                          >
                            拒绝
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                </section>
              )}

              {/* Invite Friends */}
              {isWritable && (canManage || group.join_policy !== 'approval') && (
                <section className="drawer-section">
                  <div className="section-title-row">
                    <div className="section-title">
                      <UserPlus size={15} />
                      <span>邀请好友入群</span>
                    </div>
                    <button
                      type="button"
                      className="btn-ghost-sm"
                      onClick={() => setShowInvite((v) => !v)}
                    >
                      {showInvite ? '收起' : '选择好友'}
                    </button>
                  </div>

                  {showInvite && (
                    <div className="sub-form">
                      {invitableFriends.length === 0 ? (
                        <div className="empty-inline">
                          没有可邀请的新好友（好友均已在群或列表为空）
                        </div>
                      ) : (
                        <>
                          <div className="selectable-member-list compact">
                            {invitableFriends.map((f) => {
                              const checked = inviteSelected.includes(f.user_id);
                              return (
                                <label
                                  key={f.user_id}
                                  className={`selectable-member-row${
                                    checked ? ' selected' : ''
                                  }`}
                                >
                                  <input
                                    type="checkbox"
                                    checked={checked}
                                    onChange={() =>
                                      setInviteSelected((prev) =>
                                        prev.includes(f.user_id)
                                          ? prev.filter((id) => id !== f.user_id)
                                          : [...prev, f.user_id]
                                      )
                                    }
                                  />
                                  <Avatar
                                    name={f.display_name || f.username}
                                    seed={f.user_id}
                                    size="sm"
                                  />
                                  <div className="reader-info">
                                    <div className="reader-name">
                                      {f.display_name || f.username}
                                    </div>
                                    <div className="reader-sub">@{f.username}</div>
                                  </div>
                                </label>
                              );
                            })}
                          </div>
                          <button
                            type="button"
                            className="btn btn-primary btn-sm btn-block"
                            onClick={() => void handleInvite()}
                            disabled={inviting || inviteSelected.length === 0}
                          >
                            {inviting
                              ? '正在邀请并轮换群密钥...'
                              : `确认邀请 (${inviteSelected.length})`}
                          </button>
                        </>
                      )}
                    </div>
                  )}
                </section>
              )}

              {/* Members List */}
              <section className="drawer-section">
                <div className="section-title">
                  <span>群成员 ({group.members.length})</span>
                </div>
                <div className="member-list">
                  {group.members.map((member) => {
                    const isSelf = member.user_id === me?.id;
                    const canKick =
                      isWritable &&
                      !isSelf &&
                      ((isOwner && member.role !== 'owner') ||
                        (isAdmin && member.role === 'member'));
                    const canChangeRole =
                      isWritable && isOwner && !isSelf && member.role !== 'owner';
                    const canTransfer =
                      isWritable &&
                      isOwner &&
                      !isSelf &&
                      member.user_status === 'active';

                    return (
                      <div key={member.user_id} className="member-row">
                        <Avatar
                          name={member.display_name || member.username}
                          seed={member.user_id}
                          size="sm"
                          banned={member.user_status === 'banned'}
                        />
                        <div className="member-info">
                          <div className="member-name-line">
                            <span className="member-name">
                              {member.display_name || member.username}
                              {isSelf ? ' (我)' : ''}
                            </span>
                            {member.role === 'owner' && (
                              <span className="role-pill role-owner">
                                <Crown size={10} /> 群主
                              </span>
                            )}
                            {member.role === 'admin' && (
                              <span className="role-pill role-admin">
                                <Shield size={10} /> 管理员
                              </span>
                            )}
                            {member.user_status === 'banned' && (
                              <span className="mini-tag tag-danger">已封禁</span>
                            )}
                          </div>
                          <div className="member-sub">@{member.username}</div>
                        </div>

                        <div className="member-actions">
                          {canChangeRole && (
                            <button
                              type="button"
                              className="btn btn-ghost btn-xs"
                              onClick={() =>
                                void handleRoleToggle(
                                  member.user_id,
                                  member.role === 'admin' ? 'member' : 'admin'
                                )
                              }
                              disabled={busyAction === member.user_id}
                              title={
                                member.role === 'admin' ? '取消管理员' : '设为管理员'
                              }
                            >
                              {member.role === 'admin' ? '撤管' : '设管'}
                            </button>
                          )}

                          {canTransfer &&
                            (confirmTransferId === member.user_id ? (
                              <button
                                type="button"
                                className="btn btn-amber btn-xs"
                                onClick={() => void handleTransfer(member.user_id)}
                                disabled={busyAction === member.user_id}
                              >
                                确认转让
                              </button>
                            ) : (
                              <button
                                type="button"
                                className="icon-btn icon-btn-sm"
                                onClick={() => setConfirmTransferId(member.user_id)}
                                title="转让群主给该成员"
                              >
                                <ArrowRightLeft size={14} />
                              </button>
                            ))}

                          {canKick && (
                            <button
                              type="button"
                              className="icon-btn icon-btn-sm icon-btn-danger"
                              onClick={() => void handleKickOrLeave(member.user_id)}
                              disabled={busyAction === member.user_id}
                              title="移出群组（将触发群密钥轮换）"
                            >
                              <UserMinus size={14} />
                            </button>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </section>

              {/* Danger Actions: Leave / Disband */}
              <section className="drawer-section drawer-danger-zone">
                {!isOwner && me && (
                  <button
                    type="button"
                    className="btn btn-danger btn-block"
                    onClick={() => void handleKickOrLeave(me.id)}
                    disabled={busyAction === me.id}
                  >
                    <LogOut size={15} />
                    <span>退出群组</span>
                  </button>
                )}

                {isOwner && isWritable && (
                  <>
                    <p className="helper-text">
                      群主如需退出，请先将群主身份转让给其他成员，或直接解散群组。
                    </p>
                    {!confirmDisband ? (
                      <button
                        type="button"
                        className="btn btn-danger btn-block"
                        onClick={() => setConfirmDisband(true)}
                      >
                        <Trash2 size={15} />
                        <span>解散群组</span>
                      </button>
                    ) : (
                      <div className="modal-actions-row">
                        <button
                          type="button"
                          className="btn btn-secondary"
                          onClick={() => setConfirmDisband(false)}
                        >
                          取消
                        </button>
                        <button
                          type="button"
                          className="btn btn-danger"
                          onClick={() => void handleDisband()}
                          disabled={busyAction === 'disband'}
                        >
                          {busyAction === 'disband' ? '解散中...' : '确认永久解散'}
                        </button>
                      </div>
                    )}
                  </>
                )}
              </section>
            </>
          )}
        </div>
      </aside>
    </div>
  );
}
