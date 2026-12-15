import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  Ban,
  Check,
  CheckCheck,
  ChevronUp,
  Info,
  KeyRound,
  RefreshCw,
  RotateCcw,
  Send,
  ShieldAlert,
  ShieldCheck,
  Smile,
} from 'lucide-react';
import { formatErrorMessage } from '../../api/client';
import { Avatar } from '../../components/Avatar';
import { MAX_MESSAGE_CODEPOINTS } from '../../crypto';
import { useAuthStore } from '../../stores/useAuthStore';
import { useChatStore, type DecryptedMessage } from '../../stores/useChatStore';
import { toast } from '../../stores/useToastStore';
import { countCodePoints, formatTimeShort } from '../../utils/format';
import { sound } from '../../utils/sound';
import { EmojiPicker } from './EmojiPicker';
import { ReadersModal } from './ReadersModal';
import { SafetyNumberModal } from './SafetyNumberModal';

const RECALL_WINDOW_MS = 120_000;

interface ChatPanelProps {
  onOpenGroupDrawer: (groupId: string) => void;
  onMobileBack?: () => void;
}

export function ChatPanel({ onOpenGroupDrawer, onMobileBack }: ChatPanelProps) {
  const user = useAuthStore((s) => s.user);
  const activeConversationId = useChatStore((s) => s.activeConversationId);
  const conversations = useChatStore((s) => s.conversations);
  const messagesByConv = useChatStore((s) => s.messagesByConv);
  const hasMoreByConv = useChatStore((s) => s.hasMoreByConv);
  const loadingMessagesByConv = useChatStore((s) => s.loadingMessagesByConv);
  const userProfiles = useChatStore((s) => s.userProfiles);
  const keyChangedAlerts = useChatStore((s) => s.keyChangedAlerts);
  const rotatingGroups = useChatStore((s) => s.rotatingGroups);

  const loadMoreMessages = useChatStore((s) => s.loadMoreMessages);
  const sendMessage = useChatStore((s) => s.sendMessage);
  const recallMessage = useChatStore((s) => s.recallMessage);
  const reportRead = useChatStore((s) => s.reportRead);
  const rotateGroupKey = useChatStore((s) => s.rotateGroupKey);

  const [draft, setDraft] = useState('');
  const [sending, setSending] = useState(false);
  const [recallingId, setRecallingId] = useState<string | null>(null);
  const [showEmoji, setShowEmoji] = useState(false);
  const [showSafetyModal, setShowSafetyModal] = useState(false);
  const [readersMsgId, setReadersMsgId] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const messagesEndRef = useRef<HTMLDivElement | null>(null);
  const messagesContainerRef = useRef<HTMLDivElement | null>(null);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const prevLastMsgIdRef = useRef<string | null>(null);
  const isComposingRef = useRef(false);

  const conv = useMemo(
    () => conversations.find((c) => c.id === activeConversationId) ?? null,
    [conversations, activeConversationId]
  );

  const messages = useMemo(
    () => (activeConversationId ? messagesByConv[activeConversationId] ?? [] : []),
    [messagesByConv, activeConversationId]
  );

  const hasMore = activeConversationId
    ? Boolean(hasMoreByConv[activeConversationId])
    : false;
  const loadingMessages = activeConversationId
    ? Boolean(loadingMessagesByConv[activeConversationId])
    : false;

  const hasRecallableMessage = useMemo(() => {
    if (!user) return false;
    return messages.some(
      (m) =>
        m.sender_id === user.id &&
        m.status === 'normal' &&
        Date.now() - m.created_at_ms < RECALL_WINDOW_MS
    );
  }, [messages, user]);

  useEffect(() => {
    if (!hasRecallableMessage) return;
    setNowMs(Date.now());
    const id = setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => clearInterval(id);
  }, [hasRecallableMessage]);

  useEffect(() => {
    setShowEmoji(false);
    setShowSafetyModal(false);
    setReadersMsgId(null);
    prevLastMsgIdRef.current = null;
  }, [activeConversationId]);

  useEffect(() => {
    if (!activeConversationId || messages.length === 0) return;
    const latest = messages[messages.length - 1];
    if (latest.id !== prevLastMsgIdRef.current) {
      prevLastMsgIdRef.current = latest.id;
      messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
      reportRead(activeConversationId, latest.seq);
    }
  }, [activeConversationId, messages, reportRead]);

  if (!conv || !user) {
    return (
      <div className="chat-empty-state">
        <span className="tg-empty-pill">选择一个会话开始聊天</span>
      </div>
    );
  }

  const isGroup = conv.type === 'group';
  const title = isGroup
    ? conv.group?.name ?? '未命名群组'
    : conv.peer?.remark || conv.peer?.display_name || conv.peer?.username || '未知用户';

  const isGroupBanned = isGroup && conv.group?.status === 'banned';
  const isGroupDisbanded = isGroup && conv.group?.status === 'disbanded';
  const isPeerBanned = !isGroup && conv.peer?.status === 'banned';
  const isNotFriend = !isGroup && conv.peer && !conv.peer.is_friend;
  const peerKeyChanged =
    !isGroup && conv.peer ? Boolean(keyChangedAlerts[conv.peer.user_id]) : false;

  const composerDisabledReason = isGroupBanned
    ? `群组已封禁（${conv.group?.ban_reason || '违规'}）`
    : isGroupDisbanded
      ? '群组已解散'
      : isPeerBanned
        ? '对方账号已封禁'
        : isNotFriend
          ? '已不是好友关系'
          : null;

  const codePointCount = countCodePoints(draft);
  const isOverLimit = codePointCount > MAX_MESSAGE_CODEPOINTS;
  const showCounter = codePointCount > 3500;
  const isRotating = Boolean(rotatingGroups[conv.id]);

  const peerLastReadSeq =
    !isGroup && conv.peer
      ? conv.members_read_state.find((m) => m.user_id === conv.peer?.user_id)
          ?.last_read_seq ?? 0
      : 0;

  const getSenderName = (senderId: string): string => {
    if (senderId === user.id) return user.display_name || user.username;
    if (!isGroup && conv.peer && conv.peer.user_id === senderId) {
      return conv.peer.remark || conv.peer.display_name || conv.peer.username;
    }
    const profile = userProfiles[senderId];
    return profile ? profile.display_name || profile.username : senderId.slice(0, 8);
  };

  const getGroupReadStats = (msg: DecryptedMessage) => {
    const otherStates = conv.members_read_state.filter(
      (m) => m.user_id !== msg.sender_id
    );
    const readCount = otherStates.filter((m) => m.last_read_seq >= msg.seq).length;
    const totalOthers = Math.max(
      otherStates.length,
      (conv.group?.member_count ?? 1) - 1
    );
    return { readCount, totalOthers };
  };

  const handleInsertEmoji = (emoji: string) => {
    sound.playClick();
    const el = textareaRef.current;
    if (!el) {
      setDraft((prev) => prev + emoji);
      return;
    }
    const start = el.selectionStart ?? draft.length;
    const end = el.selectionEnd ?? draft.length;
    const next = draft.slice(0, start) + emoji + draft.slice(end);
    setDraft(next);
    requestAnimationFrame(() => {
      el.focus();
      const pos = start + emoji.length;
      el.setSelectionRange(pos, pos);
    });
  };

  const handleSend = async () => {
    if (sending || composerDisabledReason || isOverLimit) return;
    if (!draft.trim()) return;

    const textToSend = draft;
    setSending(true);
    setShowEmoji(false);
    try {
      await sendMessage(conv.id, textToSend);
      setDraft('');
      textareaRef.current?.focus();
    } catch (err: unknown) {
      toast.error(formatErrorMessage(err, '发送失败'));
    } finally {
      setSending(false);
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey && !isComposingRef.current) {
      e.preventDefault();
      void handleSend();
    }
  };

  const handleRecall = async (msg: DecryptedMessage) => {
    if (recallingId) return;
    setRecallingId(msg.id);
    try {
      await recallMessage(conv.id, msg.id);
    } catch (err: unknown) {
      toast.error(formatErrorMessage(err, '撤回失败'));
    } finally {
      setRecallingId(null);
    }
  };

  const handleManualRotate = async () => {
    try {
      await rotateGroupKey(conv.id);
      toast.success('群密钥已更新');
    } catch (err: unknown) {
      toast.error(formatErrorMessage(err, '更新失败'));
    }
  };

  return (
    <div className="chat-panel">
      {/* Telegram-style Minimal Top Header */}
      <header className="chat-header">
        <div className="chat-header-left">
          {onMobileBack && (
            <button
              type="button"
              className="icon-btn mobile-only-btn"
              onClick={onMobileBack}
              aria-label="返回"
            >
              <ArrowLeft size={19} />
            </button>
          )}
          <Avatar
            name={title}
            seed={conv.id}
            isGroup={isGroup}
            banned={Boolean(isGroupBanned || isPeerBanned)}
          />
          <div className="chat-header-info">
            <div className="chat-header-title-row">
              <h3>{title}</h3>
            </div>
            <div className="chat-header-sub">
              {isGroup && conv.group
                ? `${conv.group.member_count} 位成员`
                : conv.peer
                  ? `@${conv.peer.username}`
                  : ''}
            </div>
          </div>
        </div>

        <div className="chat-header-actions">
          {!isGroup && conv.peer && (
            <button
              type="button"
              className={`icon-btn${peerKeyChanged ? ' btn-amber-outline' : ''}`}
              onClick={() => setShowSafetyModal(true)}
              title="安全指纹"
              aria-label="安全指纹"
            >
              {peerKeyChanged ? (
                <ShieldAlert size={18} className="text-amber" />
              ) : (
                <ShieldCheck size={18} />
              )}
            </button>
          )}

          {isGroup && (
            <button
              type="button"
              className="icon-btn"
              onClick={() => onOpenGroupDrawer(conv.id)}
              title="群信息"
              aria-label="群信息"
            >
              <Info size={19} />
            </button>
          )}
        </div>
      </header>

      {/* Compact Contextual Banners */}
      {isGroupBanned && (
        <div className="chat-banner banner-danger" role="alert">
          <Ban size={15} />
          <span>群组已封禁：{conv.group?.ban_reason || '违规'}</span>
        </div>
      )}

      {peerKeyChanged && !isGroup && (
        <div className="chat-banner banner-amber" role="alert">
          <AlertTriangle size={15} />
          <span>对方安全密钥已变更</span>
          <button
            type="button"
            className="banner-action-btn"
            onClick={() => setShowSafetyModal(true)}
          >
            查看
          </button>
        </div>
      )}

      {isGroup &&
        conv.group?.status === 'active' &&
        conv.group?.needs_key_rotation && (
          <div className="chat-banner banner-amber">
            <KeyRound size={14} />
            <span>群成员有变动，待更新群密钥</span>
            <button
              type="button"
              className="banner-action-btn"
              onClick={() => void handleManualRotate()}
              disabled={isRotating}
            >
              <RefreshCw size={12} className={isRotating ? 'spin' : undefined} />
              <span>{isRotating ? '更新中' : '更新'}</span>
            </button>
          </div>
        )}

      {/* Message Stream */}
      <div className="messages-scroll" ref={messagesContainerRef}>
        <div className="messages-inner">
          {hasMore && (
            <div className="load-more-wrap">
              <button
                type="button"
                className="load-more-pill"
                onClick={() => void loadMoreMessages(conv.id)}
                disabled={loadingMessages}
              >
                <ChevronUp size={14} />
                <span>{loadingMessages ? '加载中...' : '更早消息'}</span>
              </button>
            </div>
          )}

          {loadingMessages && messages.length === 0 ? (
            <div className="messages-placeholder">
              <span className="tg-empty-pill">加载中...</span>
            </div>
          ) : messages.length === 0 ? (
            <div className="messages-placeholder">
              <span className="tg-empty-pill">暂无消息</span>
            </div>
          ) : (
            messages.map((msg) => {
              const isMine = msg.sender_id === user.id;
              const senderName = getSenderName(msg.sender_id);

              if (msg.status === 'recalled') {
                return (
                  <div key={msg.id} className="msg-recalled-row">
                    <span className="msg-recalled-pill">
                      {isMine ? '你撤回了一条消息' : `${senderName} 撤回了一条消息`}
                    </span>
                  </div>
                );
              }

              const elapsedMs = nowMs - msg.created_at_ms;
              const remainingSec = Math.ceil((RECALL_WINDOW_MS - elapsedMs) / 1000);
              const canRecall =
                isMine &&
                !isGroupBanned &&
                !isGroupDisbanded &&
                remainingSec > 0 &&
                remainingSec <= 120;

              const groupStats = isGroup && isMine ? getGroupReadStats(msg) : null;
              const isDirectRead = !isGroup && isMine && msg.seq <= peerLastReadSeq;

              return (
                <div
                  key={msg.id}
                  className={`msg-row${isMine ? ' msg-mine' : ' msg-theirs'}`}
                >
                  {!isMine && isGroup && (
                    <Avatar name={senderName} seed={msg.sender_id} size="sm" />
                  )}

                  <div className="msg-column">
                    <div className="msg-bubble-line">
                      {isMine && canRecall && (
                        <button
                          type="button"
                          className="recall-btn"
                          onClick={() => void handleRecall(msg)}
                          disabled={recallingId === msg.id}
                          title="撤回"
                        >
                          <RotateCcw size={12} />
                          <span>
                            {recallingId === msg.id ? '...' : `${remainingSec}s`}
                          </span>
                        </button>
                      )}

                      <div
                        className={`msg-bubble${isMine ? ' bubble-mine' : ' bubble-theirs'}${
                          msg.decryptError ? ' bubble-error' : ''
                        }`}
                      >
                        {!isMine && isGroup && (
                          <div className="msg-sender-name">{senderName}</div>
                        )}

                        <div className="msg-body-wrap">
                          {msg.decryptError ? (
                            <div className="decrypt-error-content">
                              <ShieldAlert size={14} />
                              <span>{msg.decryptError}</span>
                            </div>
                          ) : (
                            <div className="msg-text">{msg.plaintext ?? ''}</div>
                          )}

                          <span className="msg-meta-inline">
                            <span className="msg-time">
                              {formatTimeShort(msg.created_at_ms)}
                            </span>

                            {isMine && !isGroup && (
                              <span
                                className={`read-tick${isDirectRead ? ' is-read' : ''}`}
                                title={isDirectRead ? '已读' : '未读'}
                              >
                                {isDirectRead ? (
                                  <CheckCheck size={14} />
                                ) : (
                                  <Check size={14} />
                                )}
                              </span>
                            )}

                            {isMine && isGroup && groupStats && (
                              <button
                                type="button"
                                className={`read-tag-btn${
                                  groupStats.totalOthers > 0 &&
                                  groupStats.readCount >= groupStats.totalOthers
                                    ? ' is-all-read'
                                    : ''
                                }`}
                                onClick={() => setReadersMsgId(msg.id)}
                                title="查看已读成员"
                              >
                                {groupStats.readCount > 0 ? (
                                  <CheckCheck size={14} />
                                ) : (
                                  <Check size={14} />
                                )}
                                {groupStats.totalOthers > 0 && (
                                  <span>
                                    {groupStats.readCount >= groupStats.totalOthers
                                      ? '全读'
                                      : `${groupStats.readCount}`}
                                  </span>
                                )}
                              </button>
                            )}
                          </span>
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              );
            })
          )}
          <div ref={messagesEndRef} />
        </div>
      </div>

      {/* Floating Telegram Composer */}
      <div className="composer-area">
        {composerDisabledReason ? (
          <div className="composer-disabled-box">
            <Ban size={15} />
            <span>{composerDisabledReason}</span>
          </div>
        ) : (
          <div className="composer-inner">
            {showEmoji && (
              <div className="emoji-popover-anchor">
                <EmojiPicker
                  onSelect={handleInsertEmoji}
                  onClose={() => setShowEmoji(false)}
                />
              </div>
            )}

            <div className="composer-pill">
              <button
                type="button"
                className={`icon-btn${showEmoji ? ' active' : ''}`}
                onClick={() => setShowEmoji((v) => !v)}
                title="表情"
                aria-label="表情"
              >
                <Smile size={20} />
              </button>

              <textarea
                ref={textareaRef}
                className="composer-textarea"
                rows={1}
                placeholder="输入消息..."
                value={draft}
                onChange={(e) => setDraft(e.target.value)}
                onKeyDown={handleKeyDown}
                onCompositionStart={() => {
                  isComposingRef.current = true;
                }}
                onCompositionEnd={() => {
                  isComposingRef.current = false;
                }}
                disabled={sending}
              />

              {showCounter && (
                <span
                  className={`char-counter-float${isOverLimit ? ' over-limit' : ''}`}
                >
                  {codePointCount}/{MAX_MESSAGE_CODEPOINTS}
                </span>
              )}
            </div>

            <button
              type="button"
              className="send-circle-btn"
              onClick={() => void handleSend()}
              disabled={sending || isOverLimit || !draft.trim()}
              title="发送"
              aria-label="发送"
            >
              <Send size={19} />
            </button>
          </div>
        )}
      </div>

      {/* Modals */}
      {showSafetyModal && !isGroup && conv.peer && (
        <SafetyNumberModal
          peerId={conv.peer.user_id}
          peerName={conv.peer.display_name || conv.peer.username}
          onClose={() => setShowSafetyModal(false)}
        />
      )}

      {readersMsgId && isGroup && (
        <ReadersModal
          conversationId={conv.id}
          messageId={readersMsgId}
          onClose={() => setReadersMsgId(null)}
        />
      )}
    </div>
  );
}
