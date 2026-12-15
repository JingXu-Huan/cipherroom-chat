import { useEffect, useState } from 'react';
import { CheckCheck, Clock, X } from 'lucide-react';
import { apiClient, formatErrorMessage } from '../../api/client';
import type { MessageReadersDTO } from '../../api/types';
import { Avatar } from '../../components/Avatar';
import { formatTimeShort } from '../../utils/format';

interface ReadersModalProps {
  conversationId: string;
  messageId: string;
  onClose: () => void;
}

export function ReadersModal({
  conversationId,
  messageId,
  onClose,
}: ReadersModalProps) {
  const [data, setData] = useState<MessageReadersDTO | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<'read' | 'unread'>('read');

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    apiClient
      .getMessageReaders(conversationId, messageId)
      .then((res) => {
        if (!active) return;
        setData(res);
        setLoading(false);
      })
      .catch((err: unknown) => {
        if (!active) return;
        setError(formatErrorMessage(err, '获取已读成员名单失败'));
        setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [conversationId, messageId]);

  const list =
    tab === 'read' ? data?.read_members ?? [] : data?.unread_members ?? [];

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal-card modal-sm"
        role="dialog"
        aria-modal="true"
        aria-label="群消息已读回执详情"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <div className="modal-title-row">
            <CheckCheck size={19} className="text-emerald" />
            <h3>消息已读详情</h3>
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
          {loading ? (
            <div className="modal-loading">正在核对群成员已读游标...</div>
          ) : error ? (
            <div className="inline-error">{error}</div>
          ) : data ? (
            <>
              <div className="segmented-tabs">
                <button
                  type="button"
                  className={`seg-tab${tab === 'read' ? ' active' : ''}`}
                  onClick={() => setTab('read')}
                >
                  已读 ({data.read_members.length})
                </button>
                <button
                  type="button"
                  className={`seg-tab${tab === 'unread' ? ' active' : ''}`}
                  onClick={() => setTab('unread')}
                >
                  未读 ({data.unread_members.length})
                </button>
              </div>

              <div className="readers-list">
                {list.length === 0 ? (
                  <div className="empty-list-hint">
                    {tab === 'read' ? '暂无人已读' : '全员均已阅读'}
                  </div>
                ) : (
                  list.map((member) => (
                    <div key={member.user_id} className="reader-row">
                      <Avatar
                        name={member.display_name || member.username}
                        seed={member.user_id}
                        size="sm"
                      />
                      <div className="reader-info">
                        <div className="reader-name">
                          {member.display_name || member.username}
                        </div>
                        <div className="reader-sub">@{member.username}</div>
                      </div>
                      {tab === 'read' && member.last_read_at_ms && (
                        <div className="reader-time">
                          <Clock size={12} />
                          <span>{formatTimeShort(member.last_read_at_ms)}</span>
                        </div>
                      )}
                    </div>
                  ))
                )}
              </div>
            </>
          ) : null}
        </div>
      </div>
    </div>
  );
}
