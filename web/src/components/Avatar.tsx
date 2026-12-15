import { Users } from 'lucide-react';
import { getAvatarGradient, getInitials } from '../utils/format';

interface AvatarProps {
  name: string;
  seed: string;
  size?: 'sm' | 'md' | 'lg';
  isGroup?: boolean;
  banned?: boolean;
}

export function Avatar({
  name,
  seed,
  size = 'md',
  isGroup = false,
  banned = false,
}: AvatarProps) {
  const gradient = banned
    ? 'linear-gradient(135deg, #475569, #1e293b)'
    : getAvatarGradient(seed || name);

  return (
    <div
      className={`avatar avatar-${size}${banned ? ' avatar-banned' : ''}`}
      style={{ background: gradient }}
      aria-hidden="true"
    >
      {isGroup ? (
        <Users size={size === 'sm' ? 15 : size === 'lg' ? 22 : 18} />
      ) : (
        <span>{getInitials(name)}</span>
      )}
    </div>
  );
}
