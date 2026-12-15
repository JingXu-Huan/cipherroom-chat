import { useState } from 'react';
import { Users, X } from 'lucide-react';
import { formatErrorMessage } from '../../api/client';
import type { GroupJoinPolicy } from '../../api/types';
import { Avatar } from '../../components/Avatar';
import { useChatStore } from '../../stores/useChatStore';

interface CreateGroupModalProps {
  onClose: () => void;
  onCreated?: (groupId: string) => void;
}

export function CreateGroupModal({ onClose, onCreated }: CreateGroupModalProps) {
  const friends = useChatStore((s) => s.friends);
  const createGroup = useChatStore((s) => s.createGroup);

  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [joinPolicy, setJoinPolicy] = useState<GroupJoinPolicy>('approval');
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const activeFriends = friends.filter((f) => f.status === 'active');

  const toggleFriend = (userId: string) => {
    setSelectedIds((prev) =>
      prev.includes(userId)
        ? prev.filter((id) => id !== userId)
        : [...prev, userId]
    );
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const trimmedName = name.trim();
    if (trimmedName.length < 2 || trimmedName.length > 40) {
      setError('群名称长度需在 2~40 个字符之间');
      return;
    }
    if (description.trim().length > 200) {
      setError('群简介不得超过 200 个字符');
      return;
    }

    setSubmitting(true);
    try {
      const group = await createGroup({
        name: trimmedName,
        description: description.trim(),
        joinPolicy,
        memberIds: selectedIds,
      });
      onCreated?.(group.id);
      onClose();
    } catch (err: unknown) {
      setError(formatErrorMessage(err, '创建群组失败'));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal-card modal-md"
        role="dialog"
        aria-modal="true"
        aria-label="创建端到端加密群组"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <div className="modal-title-row">
            <Users size={19} className="text-blue" />
            <h3>新建群聊</h3>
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
            <label htmlFor="cg-name">群组名称（2~40 字符）</label>
            <input
              id="cg-name"
              type="text"
              className="text-input"
              placeholder="例如：核心研发组"
              maxLength={40}
              value={name}
              onChange={(e) => setName(e.target.value)}
              disabled={submitting}
            />
          </div>

          <div className="field-group">
            <label htmlFor="cg-desc">群组简介（选填，≤200 字）</label>
            <textarea
              id="cg-desc"
              className="text-input"
              rows={2}
              placeholder="说明群组用途或内部沟通规范"
              maxLength={200}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              disabled={submitting}
            />
          </div>

          <div className="field-group">
            <label htmlFor="cg-policy">入群策略</label>
            <select
              id="cg-policy"
              className="text-input"
              value={joinPolicy}
              onChange={(e) => setJoinPolicy(e.target.value as GroupJoinPolicy)}
              disabled={submitting}
            >
              <option value="approval">需要审批</option>
              <option value="open">自由加入</option>
              <option value="invite_only">仅限邀请</option>
            </select>
          </div>

          <div className="field-group">
            <label>
              选择初始群成员（已选 {selectedIds.length} 位好友）
            </label>
            {activeFriends.length === 0 ? (
              <div className="empty-inline">
                暂无可邀请的正常好友，您也可以先创建群组后再邀请好友。
              </div>
            ) : (
              <div className="selectable-member-list">
                {activeFriends.map((friend) => {
                  const checked = selectedIds.includes(friend.user_id);
                  return (
                    <label
                      key={friend.user_id}
                      className={`selectable-member-row${checked ? ' selected' : ''}`}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleFriend(friend.user_id)}
                        disabled={submitting}
                      />
                      <Avatar
                        name={friend.display_name || friend.username}
                        seed={friend.user_id}
                        size="sm"
                      />
                      <div className="reader-info">
                        <div className="reader-name">
                          {friend.display_name || friend.username}
                        </div>
                        <div className="reader-sub">@{friend.username}</div>
                      </div>
                    </label>
                  );
                })}
              </div>
            )}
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
              {submitting ? '创建中...' : '创建群组'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
