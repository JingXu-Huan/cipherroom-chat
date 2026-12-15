import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Ban,
  KeyRound,
  MessageSquarePlus,
  Plus,
  Search,
  UserPlus,
  Users,
} from 'lucide-react';
import { Avatar } from '../../components/Avatar';
import { useChatStore } from '../../stores/useChatStore';
import { formatTimeShort } from '../../utils/format';

interface ConversationListProps {
  onOpenCreateGroup: () => void;
  onOpenJoinGroup: () => void;
  onOpenAddFriend: () => void;
  onSelectDone?: () => void;
}

export function ConversationList({
  onOpenCreateGroup,
  onOpenJoinGroup,
  onOpenAddFriend,
  onSelectDone,
}: ConversationListProps) {
  const conversations = useChatStore((s) => s.conversations);
  const conversationPreviews = useChatStore((s) => s.conversationPreviews);
  const activeConversationId = useChatStore((s) => s.activeConversationId);
  const selectConversation = useChatStore((s) => s.selectConversation);
  const loadingInitial = useChatStore((s) => s.loadingInitial);

  const [filter, setFilter] = useState('');
  const [menuOpen, setMenuOpen] = useState(false);
  const menuWrapRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!menuOpen) return;
    const handlePointerDown = (e: MouseEvent) => {
      if (menuWrapRef.current && !menuWrapRef.current.contains(e.target as Node)) {
        setMenuOpen(false);
      }
    };
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [menuOpen]);

  const filtered = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return conversations;
    return conversations.filter((conv) => {
      const title =
        conv.type === 'direct'
          ? `${conv.peer?.remark ?? ''} ${conv.peer?.display_name ?? ''} ${conv.peer?.username ?? ''}`
          : conv.group?.name ?? '';
      const preview = conversationPreviews[conv.id]?.text ?? '';
      return title.toLowerCase().includes(q) || preview.toLowerCase().includes(q);
    });
  }, [conversations, conversationPreviews, filter]);

  const handleSelect = (id: string) => {
    void selectConversation(id);
    onSelectDone?.();
  };

  return (
    <div className="sidebar-panel">
      <div className="sidebar-header">
        <div className="sidebar-header-row">
          <h2>聊天</h2>
          <div className="sidebar-header-actions" ref={menuWrapRef}>
            <button
              type="button"
              className={`icon-btn plus-trigger-btn${menuOpen ? ' active' : ''}`}
              onClick={() => setMenuOpen((prev) => !prev)}
              title="发起聊天 / 添加"
              aria-label="发起聊天或添加"
              aria-expanded={menuOpen}
              aria-haspopup="menu"
            >
              <Plus size={18} />
            </button>

            {menuOpen && (
              <div className="plus-menu" role="menu">
                <button
                  type="button"
                  className="plus-menu-item"
                  role="menuitem"
                  onClick={() => {
                    setMenuOpen(false);
                    onOpenCreateGroup();
                  }}
                >
                  <MessageSquarePlus size={16} />
                  <span>发起群聊</span>
                </button>
                <button
                  type="button"
                  className="plus-menu-item"
                  role="menuitem"
                  onClick={() => {
                    setMenuOpen(false);
                    onOpenJoinGroup();
                  }}
                >
                  <Users size={16} />
                  <span>加入群组</span>
                </button>
                <button
                  type="button"
                  className="plus-menu-item"
                  role="menuitem"
                  onClick={() => {
                    setMenuOpen(false);
                    onOpenAddFriend();
                  }}
                >
                  <UserPlus size={16} />
                  <span>添加好友</span>
                </button>
              </div>
            )}
          </div>
        </div>

        <div className="search-box">
          <Search size={15} className="search-icon" />
          <input
            type="text"
            className="search-input"
            placeholder="搜索"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
        </div>
      </div>

      <div className="sidebar-scroll">
        {loadingInitial && conversations.length === 0 ? (
          <div className="empty-list-hint">加载中...</div>
        ) : filtered.length === 0 ? (
          <div className="empty-list-hint">
            {filter.trim() ? '无匹配会话' : '暂无会话'}
          </div>
        ) : (
          filtered.map((conv) => {
            const isActive = conv.id === activeConversationId;
            const isGroup = conv.type === 'group';
            const title = isGroup
              ? conv.group?.name ?? '未命名群组'
              : conv.peer?.remark ||
                conv.peer?.display_name ||
                conv.peer?.username ||
                '未知用户';
            const isBanned =
              (isGroup && conv.group?.status === 'banned') ||
              (!isGroup && conv.peer?.status === 'banned');
            const isDisbanded = isGroup && conv.group?.status === 'disbanded';
            const preview = conversationPreviews[conv.id];
            const previewText = preview
              ? preview.text
              : conv.last_message
                ? conv.last_message.status === 'recalled'
                  ? '消息已撤回'
                  : '加密消息'
                : '暂无消息';

            return (
              <button
                key={conv.id}
                type="button"
                className={`conv-item${isActive ? ' active' : ''}${isBanned ? ' is-banned' : ''}`}
                onClick={() => handleSelect(conv.id)}
              >
                <div className="conv-avatar-wrap">
                  <Avatar
                    name={title}
                    seed={conv.id}
                    isGroup={isGroup}
                    banned={isBanned}
                  />
                  {isGroup && (
                    <span className="conv-type-dot" title="群聊">
                      <Users size={10} />
                    </span>
                  )}
                </div>

                <div className="conv-item-main">
                  <div className="conv-item-top">
                    <span className="conv-title">
                      <span className="truncate">{title}</span>
                    </span>
                    <span className="conv-time">
                      {conv.last_message
                        ? formatTimeShort(conv.last_message.created_at_ms)
                        : formatTimeShort(conv.updated_at_ms)}
                    </span>
                  </div>

                  <div className="conv-item-bottom">
                    <span
                      className={`conv-preview truncate${
                        preview?.isRecalled ? ' preview-recalled' : ''
                      }${preview?.isError ? ' preview-error' : ''}`}
                    >
                      {previewText}
                    </span>

                    <div className="conv-badges">
                      {isBanned && (
                        <span className="mini-tag tag-danger" title="已封禁">
                          <Ban size={10} />
                          封禁
                        </span>
                      )}
                      {isDisbanded && (
                        <span className="mini-tag tag-muted">已解散</span>
                      )}
                      {isGroup &&
                        conv.group?.status === 'active' &&
                        conv.group?.needs_key_rotation && (
                          <span
                            className="mini-tag tag-amber"
                            title="待更新群密钥"
                          >
                            <KeyRound size={10} />
                          </span>
                        )}
                      {conv.unread_count > 0 && (
                        <span className="unread-badge">
                          {conv.unread_count > 99 ? '99+' : conv.unread_count}
                        </span>
                      )}
                    </div>
                  </div>
                </div>
              </button>
            );
          })
        )}
      </div>
    </div>
  );
}
