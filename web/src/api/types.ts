export interface ApiErrorBody {
  code: string;
  message: string;
  details?: Record<string, unknown>;
}

export interface ApiEnvelope<T> {
  data?: T;
  error?: ApiErrorBody;
}

export interface UserDTO {
  id: string;
  username: string;
  display_name: string;
  system_role: 'user' | 'super_admin';
  key_initialized: boolean;
  status: 'active' | 'banned';
  ban_reason: string | null;
  banned_until_ms: number | null;
  created_at_ms: number;
}

export interface ChallengeDTO {
  challenge_id: string;
  svg_data_url: string;
  pow_seed: string;
  pow_difficulty: number;
  expires_at_ms: number;
}

export interface AuthParamsDTO {
  auth_salt_b64: string;
  challenge_required: boolean;
}

export interface KdfParamsDTO {
  m: number;
  t: number;
  p: number;
}

export interface KeyBackupDTO {
  encrypted_blob_b64: string;
  cipher_nonce_b64: string;
  kdf_alg: 'argon2id';
  kdf_salt_b64: string;
  kdf_params: KdfParamsDTO;
  key_version: number;
  updated_at_ms?: number;
}

export interface KeyBundleDTO {
  user_id: string;
  username: string;
  display_name: string;
  identity_sign_pub_b64: string;
  identity_dh_pub_b64: string;
  dh_pub_signature_b64: string;
  key_version: number;
}

export interface UserLookupDTO {
  id: string;
  username: string;
  display_name: string;
  status: 'active' | 'banned';
  key_initialized: boolean;
}

export interface FriendRequestDTO {
  id: string;
  from_user_id: string;
  from_username: string;
  from_display_name: string;
  to_user_id: string;
  to_username: string;
  to_display_name: string;
  note: string;
  status: 'pending' | 'accepted' | 'rejected' | 'canceled';
  created_at_ms: number;
  updated_at_ms: number;
}

export interface FriendDTO {
  user_id: string;
  username: string;
  display_name: string;
  remark?: string;
  status: 'active' | 'banned';
  conversation_id: string;
  created_at_ms: number;
}

export type GroupJoinPolicy = 'open' | 'approval' | 'invite_only';
export type GroupRole = 'owner' | 'admin' | 'member';
export type GroupStatus = 'active' | 'banned' | 'disbanded';

export interface GroupMemberDTO {
  user_id: string;
  username: string;
  display_name: string;
  role: GroupRole;
  last_read_seq: number;
  last_read_at_ms: number | null;
  joined_at_ms: number;
  user_status: 'active' | 'banned';
}

export interface GroupDetailDTO {
  id: string;
  name: string;
  description: string;
  owner_id: string;
  join_policy: GroupJoinPolicy;
  max_members: number;
  current_key_epoch: number;
  needs_key_rotation: boolean;
  status: GroupStatus;
  ban_reason: string | null;
  created_at_ms: number;
  members: GroupMemberDTO[];
}

export interface GroupJoinRequestDTO {
  id: string;
  group_id: string;
  user_id: string;
  username: string;
  display_name: string;
  inviter_id: string | null;
  note: string;
  status: 'pending' | 'accepted' | 'rejected';
  reviewed_by: string | null;
  created_at_ms: number;
  updated_at_ms: number;
}

export interface GroupKeyEnvelopeInput {
  recipient_user_id: string;
  recipient_key_version: number;
  ephemeral_pub_b64: string;
  encrypted_group_key_b64: string;
  nonce_b64: string;
  signature_b64: string;
}

export interface GroupKeyEnvelopeDTO extends GroupKeyEnvelopeInput {
  group_id: string;
  key_epoch: number;
  sender_user_id: string;
  created_at_ms: number;
}

export interface DmKeyMeta {
  sender_key_version: number;
  peer_key_version: number;
}

export interface MessageDTO {
  id: string;
  conversation_id: string;
  seq: number;
  client_msg_id: string;
  sender_id: string;
  msg_type: 'text';
  key_epoch: number;
  key_meta: DmKeyMeta | null;
  ciphertext_b64: string | null;
  nonce_b64: string | null;
  msg_salt_b64: string | null;
  status: 'normal' | 'recalled';
  created_at_ms: number;
  recalled_at_ms: number | null;
}

export interface MemberReadStateDTO {
  user_id: string;
  last_read_seq: number;
  last_read_at_ms: number | null;
}

export interface ConversationPeerDTO {
  user_id: string;
  username: string;
  display_name: string;
  remark?: string;
  status: 'active' | 'banned';
  is_friend: boolean;
}

export interface ConversationGroupMetaDTO {
  name: string;
  status: GroupStatus;
  ban_reason: string | null;
  current_key_epoch: number;
  needs_key_rotation: boolean;
  member_count: number;
  my_role: GroupRole;
}

export interface ConversationSummaryDTO {
  id: string;
  type: 'direct' | 'group';
  last_seq: number;
  my_last_read_seq: number;
  unread_count: number;
  updated_at_ms: number;
  peer?: ConversationPeerDTO;
  group?: ConversationGroupMetaDTO;
  members_read_state: MemberReadStateDTO[];
  last_message: MessageDTO | null;
}

export interface ReaderDTO {
  user_id: string;
  username: string;
  display_name: string;
  last_read_seq: number;
  last_read_at_ms: number | null;
}

export interface MessageReadersDTO {
  message_id: string;
  seq: number;
  read_members: ReaderDTO[];
  unread_members: ReaderDTO[];
}

export interface SyncEventDTO {
  event_id: number;
  conversation_id: string;
  event_type: string;
  payload: Record<string, unknown>;
  created_at_ms: number;
}

export interface AdminGroupDTO {
  id: string;
  name: string;
  description: string;
  owner_id: string;
  owner_username: string;
  member_count: number;
  status: GroupStatus;
  ban_reason: string | null;
  banned_at_ms: number | null;
  created_at_ms: number;
}

export interface AuditLogDTO {
  id: string;
  admin_id: string;
  admin_username: string;
  action: 'ban_user' | 'unban_user' | 'ban_group' | 'unban_group';
  target_type: 'user' | 'group';
  target_id: string;
  reason: string;
  metadata: Record<string, unknown>;
  created_at_ms: number;
}

export interface WsFrame<T = Record<string, unknown>> {
  type: string;
  ts: number;
  payload: T;
}
