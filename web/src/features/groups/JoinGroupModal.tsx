import { useState } from 'react';
import { UserPlus, X } from 'lucide-react';
import { formatErrorMessage } from '../../api/client';
import { useChatStore } from '../../stores/useChatStore';

interface JoinGroupModalProps {
  onClose: () => void;
  onJoined?: (groupId: string) => void;
}

export function JoinGroupModal({ onClose, onJoined }: JoinGroupModalProps) {
  const joinGroupById = useChatStore((s) => s.joinGroupById);

  const [groupId, setGroupId] = useState('');
  const [note, setNote] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const trimmed = groupId.trim();
    if (!trimmed) {
      setError('请输入群组 ID');
      return;
    }

    setSubmitting(true);
    try {
      const res = await joinGroupById(trimmed, note);
      if (res.joined) {
        onJoined?.(trimmed);
      }
      onClose();
    } catch (err: unknown) {
      setError(formatErrorMessage(err, '加入群组失败'));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal-card modal-sm"
        role="dialog"
        aria-modal="true"
        aria-label="通过群 ID 加入群组"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <div className="modal-title-row">
            <UserPlus size={18} className="text-blue" />
            <h3>加入群组</h3>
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

        <form className="modal-body" onSubmit={handleSubmit}>
          <div className="field-group">
            <label htmlFor="jg-id">群组 ID</label>
            <input
              id="jg-id"
              type="text"
              className="text-input mono-text"
              placeholder="粘贴群主或成员分享的群组 UUID"
              value={groupId}
              onChange={(e) => setGroupId(e.target.value)}
              disabled={submitting}
            />
          </div>

          <div className="field-group">
            <label htmlFor="jg-note">入群附言（选填）</label>
            <input
              id="jg-note"
              type="text"
              className="text-input"
              placeholder="例如：我是前端团队成员"
              maxLength={120}
              value={note}
              onChange={(e) => setNote(e.target.value)}
              disabled={submitting}
            />
          </div>

          {error && <div className="inline-error">{error}</div>}

          <div className="modal-actions-row">
            <button
              type="button"
              className="btn btn-secondary"
              onClick={onClose}
              disabled={submitting}
            >
              取消
            </button>
            <button
              type="submit"
              className="btn btn-primary"
              disabled={submitting}
            >
              {submitting ? '提交中...' : '提交入群'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
