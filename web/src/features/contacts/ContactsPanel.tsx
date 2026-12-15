import { useMemo, useState } from 'react';
import {
  Ban,
  Check,
  MessageSquare,
  Pencil,
  Search,
  UserCheck,
  UserMinus,
  UserPlus,
  Users,
  X,
} from 'lucide-react';
import { apiClient, formatErrorMessage } from '../../api/client';
import type { UserLookupDTO } from '../../api/types';
import { Avatar } from '../../components/Avatar';
import { useAuthStore } from '../../stores/useAuthStore';
import { useChatStore } from '../../stores/useChatStore';
import { toast } from '../../stores/useToastStore';
import { formatTimeShort } from '../../utils/format';

interface ContactsPanelProps {
  onOpenChat: (conversationId: string) => void;
}

export function ContactsPanel({
  onOpenChat,
}: ContactsPanelProps) {
  const me = useAuthStore((s) => s.user);
  const friends = useChatStore((s) => s.friends);
  const incomingRequests = useChatStore((s) => s.incomingRequests);
  const outgoingRequests = useChatStore((s) => s.outgoingRequests);
  const sendFriendRequest = useChatStore((s) => s.sendFriendRequest);
  const respondFriendRequest = useChatStore((s) => s.respondFriendRequest);
  const removeFriend = useChatStore((s) => s.removeFriend);
  const updateFriendRemark = useChatStore((s) => s.updateFriendRemark);

  const [lookupInput, setLookupInput] = useState('');
  const [lookingUp, setLookingUp] = useState(false);
  const [lookupResult, setLookupResult] = useState<UserLookupDTO | null>(null);
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [requestNote, setRequestNote] = useState('');
  const [sendingReq, setSendingReq] = useState(false);

  const [busyReqId, setBusyReqId] = useState<string | null>(null);
  const [confirmRemoveId, setConfirmRemoveId] = useState<string | null>(null);
  const [editingRemarkId, setEditingRemarkId] = useState<string | null>(null);
  const [remarkDraft, setRemarkDraft] = useState('');
  const [savingRemark, setSavingRemark] = useState(false);
  const [friendFilter, setFriendFilter] = useState('');
  const [requestTab, setRequestTab] = useState<'incoming' | 'outgoing'>('incoming');

  const pendingIncoming = incomingRequests.filter((r) => r.status === 'pending');
  const pendingOutgoing = outgoingRequests.filter((r) => r.status === 'pending');

  const filteredFriends = useMemo(() => {
    const q = friendFilter.trim().toLowerCase();
    if (!q) return friends;
    return friends.filter(
      (f) =>
        f.username.toLowerCase().includes(q) ||
        (f.display_name ?? '').toLowerCase().includes(q) ||
        (f.remark ?? '').toLowerCase().includes(q)
    );
  }, [friends, friendFilter]);

  const handleSaveRemark = async (friendId: string) => {
    setSavingRemark(true);
    try {
      await updateFriendRemark(friendId, remarkDraft);
      setEditingRemarkId(null);
    } catch (err: unknown) {
      toast.error(formatErrorMessage(err, '保存备注失败'));
    } finally {
      setSavingRemark(false);
    }
  };

  const handleLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    const target = lookupInput.trim();
    setLookupError(null);
    setLookupResult(null);
    if (!target) return;

    setLookingUp(true);
    try {
      const { user } = await apiClient.lookupUser(target);
      setLookupResult(user);
    } catch (err: unknown) {
      setLookupError(formatErrorMessage(err, '未找到该精确用户名'));
    } finally {
      setLookingUp(false);
    }
  };

  const handleSendFriendRequest = async () => {
    if (!lookupResult) return;
    setSendingReq(true);
    try {
      await sendFriendRequest(lookupResult.id, requestNote.trim());
      setLookupResult(null);
      setLookupInput('');
      setRequestNote('');
    } catch (err: unknown) {
      toast.error(formatErrorMessage(err, '发送好友申请失败'));
    } finally {
      setSendingReq(false);
    }
  };

  const handleRespond = async (
    reqId: string,
    action: 'accept' | 'reject' | 'cancel'
  ) => {
    setBusyReqId(reqId);
    try {
      const convId = await respondFriendRequest(reqId, action);
      if (action === 'accept' && convId) {
        onOpenChat(convId);
      }
    } catch (err: unknown) {
      toast.error(formatErrorMessage(err, '处理好友申请失败'));
    } finally {
      setBusyReqId(null);
    }
  };

  const handleRemoveFriend = async (friendId: string) => {
    try {
      await removeFriend(friendId);
      setConfirmRemoveId(null);
    } catch (err: unknown) {
      toast.error(formatErrorMessage(err, '解除好友失败'));
    }
  };

  const isAlreadyFriend = lookupResult
    ? friends.some((f) => f.user_id === lookupResult.id)
    : false;
  const isSelf = lookupResult && me && lookupResult.id === me.id;

  return (
    <div className="contacts-panel">
      <div className="contacts-header">
        <div>
          <h2>通讯录</h2>
          <p className="contacts-subtitle">
            共 {friends.length} 位好友
            {pendingIncoming.length > 0 && (
              <span className="contacts-pending-hint">
                · {pendingIncoming.length} 条待处理申请
              </span>
            )}
          </p>
        </div>
      </div>

      <div className="contacts-grid contacts-grid-hierarchical">
        {/* Primary: Friends list */}
        <div className="contacts-col contacts-col-primary">
          <section className="card-section contacts-friends-card">
            <div className="card-section-header">
              <h3 className="card-section-title">
                <Users size={16} className="text-emerald" />
                <span>我的好友</span>
                <span className="count-pill">{friends.length}</span>
              </h3>
              {friends.length > 0 && (
                <div className="search-box contacts-friend-search">
                  <Search size={14} className="search-icon" />
                  <input
                    type="text"
                    className="search-input"
                    placeholder="筛选好友..."
                    value={friendFilter}
                    onChange={(e) => setFriendFilter(e.target.value)}
                  />
                </div>
              )}
            </div>

            {friends.length === 0 ? (
              <div className="contacts-empty-state">
                <Users size={28} className="contacts-empty-icon" />
                <div className="contacts-empty-title">暂无好友</div>
                <div className="contacts-empty-desc">
                  在右侧输入完整用户名即可查找并添加好友
                </div>
              </div>
            ) : filteredFriends.length === 0 ? (
              <div className="empty-inline-muted">未找到匹配的好友</div>
            ) : (
              <div className="contacts-clean-list">
                {filteredFriends.map((friend) => (
                  <div key={friend.user_id} className="contacts-clean-row">
                    <Avatar
                      name={friend.remark || friend.display_name || friend.username}
                      seed={friend.user_id}
                      banned={friend.status === 'banned'}
                    />
                    <div className="friend-info">
                      {editingRemarkId === friend.user_id ? (
                        <form
                          className="remark-edit-form"
                          onSubmit={(e) => {
                            e.preventDefault();
                            void handleSaveRemark(friend.user_id);
                          }}
                        >
                          <input
                            type="text"
                            className="text-input remark-input"
                            placeholder="输入好友备注（留空清除）"
                            maxLength={40}
                            value={remarkDraft}
                            onChange={(e) => setRemarkDraft(e.target.value)}
                            disabled={savingRemark}
                            autoFocus
                          />
                          <button
                            type="submit"
                            className="btn btn-primary btn-xs"
                            disabled={savingRemark}
                          >
                            保存
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost btn-xs"
                            onClick={() => setEditingRemarkId(null)}
                            disabled={savingRemark}
                          >
                            取消
                          </button>
                        </form>
                      ) : (
                        <>
                          <div className="friend-name-line">
                            <span className="friend-name">
                              {friend.remark || friend.display_name || friend.username}
                            </span>
                            {friend.status === 'banned' && (
                              <span className="mini-tag tag-danger">
                                <Ban size={10} /> 已封禁
                              </span>
                            )}
                          </div>
                          <div className="friend-sub">
                            {friend.remark
                              ? `${friend.display_name || friend.username} · @${friend.username}`
                              : `@${friend.username}`}
                          </div>
                        </>
                      )}
                    </div>

                    <div className="friend-actions">
                      <button
                        type="button"
                        className="btn btn-secondary btn-xs"
                        onClick={() => onOpenChat(friend.conversation_id)}
                      >
                        <MessageSquare size={13} />
                        <span>发消息</span>
                      </button>

                      <button
                        type="button"
                        className="icon-btn icon-btn-sm"
                        onClick={() => {
                          setConfirmRemoveId(null);
                          setEditingRemarkId(friend.user_id);
                          setRemarkDraft(friend.remark ?? '');
                        }}
                        title="设置备注"
                        aria-label="设置备注"
                      >
                        <Pencil size={14} />
                      </button>

                      {confirmRemoveId === friend.user_id ? (
                        <div className="inline-confirm">
                          <button
                            type="button"
                            className="btn btn-danger btn-xs"
                            onClick={() => void handleRemoveFriend(friend.user_id)}
                          >
                            确认解除
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost btn-xs"
                            onClick={() => setConfirmRemoveId(null)}
                          >
                            取消
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          className="icon-btn icon-btn-sm icon-btn-danger"
                          onClick={() => setConfirmRemoveId(friend.user_id)}
                          title="解除好友关系"
                          aria-label="解除好友"
                        >
                          <UserMinus size={15} />
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>

        {/* Secondary: Add friend & Friend requests */}
        <div className="contacts-col contacts-col-secondary">
          <section className="card-section">
            <h3 className="card-section-title">
              <UserPlus size={16} className="text-blue" />
              <span>添加好友</span>
            </h3>
            <form className="lookup-form" onSubmit={handleLookup}>
              <div className="search-box flex-1">
                <Search size={15} className="search-icon" />
                <input
                  type="text"
                  className="search-input"
                  placeholder="输入完整用户名"
                  value={lookupInput}
                  onChange={(e) => setLookupInput(e.target.value)}
                />
              </div>
              <button
                type="submit"
                className="btn btn-primary"
                disabled={lookingUp || !lookupInput.trim()}
              >
                {lookingUp ? '查询中...' : '查找'}
              </button>
            </form>

            {lookupError && <div className="inline-error">{lookupError}</div>}

            {lookupResult && (
              <div className="lookup-result-card">
                <div className="lookup-user-row">
                  <Avatar
                    name={lookupResult.display_name || lookupResult.username}
                    seed={lookupResult.id}
                    banned={lookupResult.status === 'banned'}
                  />
                  <div className="lookup-user-info">
                    <div className="lookup-user-name">
                      {lookupResult.display_name || lookupResult.username}
                    </div>
                    <div className="lookup-user-sub">@{lookupResult.username}</div>
                  </div>
                  {lookupResult.status === 'banned' ? (
                    <span className="badge badge-danger">已封禁</span>
                  ) : !lookupResult.key_initialized ? (
                    <span className="badge badge-amber">密钥未初始化</span>
                  ) : (
                    <span className="badge badge-emerald">密钥就绪</span>
                  )}
                </div>

                {isSelf ? (
                  <div className="helper-text">这是您自己的账号</div>
                ) : isAlreadyFriend ? (
                  <div className="helper-text text-emerald">你们已经是好友了</div>
                ) : lookupResult.status === 'banned' ? (
                  <div className="inline-error">该用户已被封禁，无法发送好友申请</div>
                ) : (
                  <div className="lookup-action-box">
                    <input
                      type="text"
                      className="text-input"
                      placeholder="附言（选填，例如：我是研发部的张三）"
                      maxLength={120}
                      value={requestNote}
                      onChange={(e) => setRequestNote(e.target.value)}
                    />
                    <button
                      type="button"
                      className="btn btn-primary btn-block"
                      onClick={() => void handleSendFriendRequest()}
                      disabled={sendingReq}
                    >
                      <UserPlus size={15} />
                      <span>{sendingReq ? '发送中...' : '发送好友申请'}</span>
                    </button>
                  </div>
                )}
              </div>
            )}
          </section>

          <section className="card-section">
            <div className="card-section-header">
              <h3 className="card-section-title">
                <UserCheck size={16} className="text-blue" />
                <span>好友申请</span>
              </h3>
              <div className="segmented-tabs" role="tablist">
                <button
                  type="button"
                  role="tab"
                  aria-selected={requestTab === 'incoming'}
                  className={`segmented-tab${requestTab === 'incoming' ? ' active' : ''}`}
                  onClick={() => setRequestTab('incoming')}
                >
                  <span>收到的</span>
                  {pendingIncoming.length > 0 && (
                    <span className="segmented-badge">{pendingIncoming.length}</span>
                  )}
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={requestTab === 'outgoing'}
                  className={`segmented-tab${requestTab === 'outgoing' ? ' active' : ''}`}
                  onClick={() => setRequestTab('outgoing')}
                >
                  <span>已发出</span>
                  {pendingOutgoing.length > 0 && (
                    <span className="segmented-badge muted">{pendingOutgoing.length}</span>
                  )}
                </button>
              </div>
            </div>

            {requestTab === 'incoming' ? (
              pendingIncoming.length === 0 ? (
                <div className="empty-inline-muted">暂无待处理的好友申请</div>
              ) : (
                <div className="contacts-clean-list">
                  {pendingIncoming.map((req) => (
                    <div key={req.id} className="contacts-clean-row">
                      <Avatar
                        name={req.from_display_name || req.from_username}
                        seed={req.from_user_id}
                        size="sm"
                      />
                      <div className="req-info">
                        <div className="req-name">
                          {req.from_display_name || req.from_username}{' '}
                          <span className="muted-inline">@{req.from_username}</span>
                        </div>
                        {req.note && <div className="req-note">附言：{req.note}</div>}
                        <div className="req-time">
                          {formatTimeShort(req.created_at_ms)}
                        </div>
                      </div>
                      <div className="req-actions">
                        <button
                          type="button"
                          className="btn btn-primary btn-xs"
                          onClick={() => void handleRespond(req.id, 'accept')}
                          disabled={busyReqId === req.id}
                        >
                          <Check size={13} />
                          <span>同意</span>
                        </button>
                        <button
                          type="button"
                          className="btn btn-ghost btn-xs"
                          onClick={() => void handleRespond(req.id, 'reject')}
                          disabled={busyReqId === req.id}
                        >
                          <X size={13} />
                          <span>拒绝</span>
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )
            ) : pendingOutgoing.length === 0 ? (
              <div className="empty-inline-muted">暂无已发出的好友申请</div>
            ) : (
              <div className="contacts-clean-list">
                {pendingOutgoing.map((req) => (
                  <div key={req.id} className="contacts-clean-row">
                    <Avatar
                      name={req.to_display_name || req.to_username}
                      seed={req.to_user_id}
                      size="sm"
                    />
                    <div className="req-info">
                      <div className="req-name">
                        {req.to_display_name || req.to_username}{' '}
                        <span className="muted-inline">@{req.to_username}</span>
                      </div>
                      {req.note && <div className="req-note">附言：{req.note}</div>}
                    </div>
                    <button
                      type="button"
                      className="btn btn-ghost btn-xs"
                      onClick={() => void handleRespond(req.id, 'cancel')}
                      disabled={busyReqId === req.id}
                    >
                      撤回申请
                    </button>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
