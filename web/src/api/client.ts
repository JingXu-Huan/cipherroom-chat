import type {
  AdminGroupDTO,
  ApiEnvelope,
  AuditLogDTO,
  AuthParamsDTO,
  ChallengeDTO,
  ConversationSummaryDTO,
  DmKeyMeta,
  FriendDTO,
  FriendRequestDTO,
  GroupDetailDTO,
  GroupJoinPolicy,
  GroupJoinRequestDTO,
  GroupKeyEnvelopeDTO,
  GroupKeyEnvelopeInput,
  KdfParamsDTO,
  KeyBackupDTO,
  KeyBundleDTO,
  MessageDTO,
  MessageReadersDTO,
  SyncEventDTO,
  UserDTO,
  UserLookupDTO,
} from './types';

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: Record<string, unknown>;

  constructor(
    status: number,
    code: string,
    message: string,
    details?: Record<string, unknown>
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export function isApiError(err: unknown): err is ApiError {
  return err instanceof ApiError;
}

const ERROR_CODE_LABELS: Record<string, string> = {
  INVALID_ARGUMENT: '请求参数有误，请检查输入',
  MESSAGE_TOO_LARGE: '消息超出长度或体积限制',
  UNSUPPORTED_MSG_TYPE: '仅支持纯文字与 Emoji 消息',
  UNAUTHORIZED: '登录已过期，请重新登录',
  INVALID_CREDENTIALS: '用户名或密码错误',
  USER_BANNED: '您的账号已被封禁',
  GROUP_BANNED: '该群组已被超级管理员封禁，当前仅可只读查看',
  FORBIDDEN: '您没有执行该操作的权限',
  NOT_FRIENDS: '双方已不是好友关系，无法发送单聊消息',
  KEY_NOT_INITIALIZED: '账号尚未完成端到端加密密钥初始化',
  NOT_FOUND: '目标资源不存在',
  CONFLICT: '状态冲突，请刷新后重试',
  DUPLICATE_USERNAME: '该用户名已被占用',
  GROUP_KEY_ROTATION_REQUIRED: '群成员已变动，正在自动轮换群密钥',
  ALREADY_FRIENDS: '你们已经是好友了',
  ALREADY_MEMBER: '用户已在该群组中',
  RECALL_WINDOW_EXPIRED: '超过 2 分钟撤回时限，无法撤回',
  CHALLENGE_REQUIRED: '请先完成图形验证码校验',
  CHALLENGE_INVALID: '验证码错误或已过期，请刷新重试',
  RATE_LIMITED: '操作过于频繁，请稍后再试',
  INTERNAL_ERROR: '服务器内部错误，请稍后重试',
};

export function formatErrorMessage(err: unknown, fallback = '操作失败，请稍后重试'): string {
  if (isApiError(err)) {
    if (err.message && err.message.trim().length > 0) {
      return err.message;
    }
    return ERROR_CODE_LABELS[err.code] ?? fallback;
  }
  if (err instanceof Error && err.message.trim().length > 0) {
    return err.message;
  }
  return fallback;
}

export interface AppVersionDTO {
  version: string;
  build: number;
  apk_url: string;
  notes?: string;
}

export interface RegisterRequest {
  username: string;
  display_name: string;
  auth_salt_b64: string;
  auth_verifier_b64: string;
  challenge_id: string;
  captcha_answer: string;
  pow_nonce: string;
  website?: string;
}

export interface LoginRequest {
  username: string;
  auth_verifier_b64: string;
  challenge_id?: string;
  captcha_answer?: string;
  pow_nonce?: string;
}

export interface KeyBackupInput {
  encrypted_blob_b64: string;
  cipher_nonce_b64: string;
  kdf_alg: 'argon2id';
  kdf_salt_b64: string;
  kdf_params: KdfParamsDTO;
}

export interface BootstrapKeysRequest {
  identity_sign_pub_b64: string;
  identity_dh_pub_b64: string;
  dh_pub_signature_b64: string;
  key_version: number;
  backup: KeyBackupInput;
}

export interface UpdateKeyBackupRequest {
  identity_sign_pub_b64?: string;
  identity_dh_pub_b64?: string;
  dh_pub_signature_b64?: string;
  key_version: number;
  backup: KeyBackupInput;
}

export interface CreateGroupRequest {
  name: string;
  description?: string;
  join_policy: GroupJoinPolicy;
  member_ids: string[];
  initial_envelopes?: GroupKeyEnvelopeInput[];
}

export interface SendMessageRequest {
  client_msg_id: string;
  msg_type: 'text';
  key_epoch: number;
  key_meta: DmKeyMeta | null;
  ciphertext_b64: string;
  nonce_b64: string;
  msg_salt_b64: string;
}

export const API_ORIGIN = (import.meta.env.VITE_API_ORIGIN ?? '').replace(/\/+$/, '');
const API_BASE = `${API_ORIGIN}/api/v1`;
const SESSION_TOKEN_STORAGE_KEY = 'cipherroom_session_token';

export function getSessionToken(): string | null {
  try {
    return globalThis.localStorage?.getItem(SESSION_TOKEN_STORAGE_KEY) ?? null;
  } catch {
    return null;
  }
}

export function setSessionToken(token: string | null): void {
  try {
    if (!globalThis.localStorage) return;
    if (token) {
      globalThis.localStorage.setItem(SESSION_TOKEN_STORAGE_KEY, token);
    } else {
      globalThis.localStorage.removeItem(SESSION_TOKEN_STORAGE_KEY);
    }
  } catch {
    // Ignore storage quota/access errors
  }
}

async function request<T>(
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
  path: string,
  body?: unknown
): Promise<T> {
  const headers: Record<string, string> = {
    'X-Requested-With': 'XMLHttpRequest',
  };
  const token = getSessionToken();
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }
  const init: RequestInit = {
    method,
    credentials: 'include',
    headers,
  };

  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }

  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path}`, init);
  } catch {
    throw new ApiError(0, 'NETWORK_ERROR', '网络连接失败，请检查服务是否可达');
  }

  let envelope: ApiEnvelope<T> | null = null;
  const contentType = response.headers.get('content-type') ?? '';
  if (contentType.includes('application/json')) {
    try {
      envelope = (await response.json()) as ApiEnvelope<T>;
    } catch {
      envelope = null;
    }
  }

  if (!response.ok || envelope?.error) {
    const code = envelope?.error?.code ?? `HTTP_${response.status}`;
    const message =
      envelope?.error?.message ??
      ERROR_CODE_LABELS[code] ??
      (response.statusText || '请求失败');
    throw new ApiError(response.status, code, message, envelope?.error?.details);
  }

  if (!envelope || envelope.data === undefined) {
    throw new ApiError(response.status, 'INVALID_RESPONSE', '服务端返回格式异常');
  }

  return envelope.data;
}

function buildQuery(params: Record<string, string | number | undefined>): string {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== '') {
      qs.set(k, String(v));
    }
  }
  const str = qs.toString();
  return str ? `?${str}` : '';
}

export const apiClient = {
  getAppVersion(): Promise<AppVersionDTO> {
    return request<AppVersionDTO>('GET', '/app/version');
  },

  // 3.1 认证与反爬
  getChallenge(): Promise<ChallengeDTO> {
    return request<ChallengeDTO>('POST', '/auth/challenge', {});
  },

  getAuthParams(username: string): Promise<AuthParamsDTO> {
    return request<AuthParamsDTO>('POST', '/auth/params', { username });
  },

  register(payload: RegisterRequest): Promise<{ user: UserDTO; session_token?: string }> {
    return request<{ user: UserDTO; session_token?: string }>('POST', '/auth/register', payload);
  },

  login(payload: LoginRequest): Promise<{ user: UserDTO; has_key_backup: boolean; session_token?: string }> {
    return request<{ user: UserDTO; has_key_backup: boolean; session_token?: string }>('POST', '/auth/login', payload);
  },

  logout(): Promise<{ ok: boolean }> {
    return request<{ ok: boolean }>('POST', '/auth/logout', {});
  },

  getMe(): Promise<{ user: UserDTO; has_key_backup: boolean }> {
    return request<{ user: UserDTO; has_key_backup: boolean }>('GET', '/auth/me');
  },

  // 3.2 密钥与备份
  bootstrapKeys(
    payload: BootstrapKeysRequest
  ): Promise<{ key_version: number; key_initialized: boolean }> {
    return request<{ key_version: number; key_initialized: boolean }>(
      'PUT',
      '/keys/bootstrap',
      payload
    );
  },

  getKeyBackup(): Promise<KeyBackupDTO> {
    return request<KeyBackupDTO>('GET', '/keys/backup');
  },

  updateKeyBackup(
    payload: UpdateKeyBackupRequest
  ): Promise<{ key_version: number; updated_at_ms: number }> {
    return request<{ key_version: number; updated_at_ms: number }>(
      'PUT',
      '/keys/backup',
      payload
    );
  },

  getKeyBundlesBatch(userIds: string[]): Promise<{ bundles: KeyBundleDTO[] }> {
    return request<{ bundles: KeyBundleDTO[] }>('POST', '/keys/bundles/batch', {
      user_ids: userIds,
    });
  },

  // 3.3 好友系统
  lookupUser(username: string): Promise<{ user: UserLookupDTO }> {
    return request<{ user: UserLookupDTO }>(
      'GET',
      `/users/lookup${buildQuery({ username })}`
    );
  },

  sendFriendRequest(
    toUserId: string,
    note = ''
  ): Promise<{ request: FriendRequestDTO }> {
    return request<{ request: FriendRequestDTO }>('POST', '/friends/requests', {
      to_user_id: toUserId,
      note,
    });
  },

  listFriendRequests(): Promise<{
    incoming: FriendRequestDTO[];
    outgoing: FriendRequestDTO[];
  }> {
    return request<{
      incoming: FriendRequestDTO[];
      outgoing: FriendRequestDTO[];
    }>('GET', '/friends/requests');
  },

  respondFriendRequest(
    requestId: string,
    action: 'accept' | 'reject' | 'cancel'
  ): Promise<{ request: FriendRequestDTO; conversation_id?: string }> {
    return request<{ request: FriendRequestDTO; conversation_id?: string }>(
      'POST',
      `/friends/requests/${encodeURIComponent(requestId)}/respond`,
      { action }
    );
  },

  listFriends(): Promise<{ friends: FriendDTO[] }> {
    return request<{ friends: FriendDTO[] }>('GET', '/friends');
  },

  setFriendRemark(friendId: string, remark: string): Promise<{ remark: string }> {
    return request<{ remark: string }>(
      'PUT',
      `/friends/${encodeURIComponent(friendId)}/remark`,
      { remark }
    );
  },

  removeFriend(friendId: string): Promise<{ ok: boolean }> {
    return request<{ ok: boolean }>(
      'DELETE',
      `/friends/${encodeURIComponent(friendId)}`
    );
  },

  // 3.4 群组与群密钥
  createGroup(payload: CreateGroupRequest): Promise<{ group: GroupDetailDTO }> {
    return request<{ group: GroupDetailDTO }>('POST', '/groups', payload);
  },

  getGroup(groupId: string): Promise<{ group: GroupDetailDTO }> {
    return request<{ group: GroupDetailDTO }>(
      'GET',
      `/groups/${encodeURIComponent(groupId)}`
    );
  },

  updateGroup(
    groupId: string,
    payload: { name?: string; description?: string; join_policy?: GroupJoinPolicy }
  ): Promise<{ group: GroupDetailDTO }> {
    return request<{ group: GroupDetailDTO }>(
      'PATCH',
      `/groups/${encodeURIComponent(groupId)}`,
      payload
    );
  },

  joinGroup(
    groupId: string,
    note = ''
  ): Promise<{ joined: boolean; request?: GroupJoinRequestDTO }> {
    return request<{ joined: boolean; request?: GroupJoinRequestDTO }>(
      'POST',
      `/groups/${encodeURIComponent(groupId)}/join`,
      { note }
    );
  },

  listGroupJoinRequests(
    groupId: string
  ): Promise<{ requests: GroupJoinRequestDTO[] }> {
    return request<{ requests: GroupJoinRequestDTO[] }>(
      'GET',
      `/groups/${encodeURIComponent(groupId)}/join-requests`
    );
  },

  reviewGroupJoinRequest(
    groupId: string,
    requestId: string,
    action: 'accept' | 'reject'
  ): Promise<{ request: GroupJoinRequestDTO }> {
    return request<{ request: GroupJoinRequestDTO }>(
      'POST',
      `/groups/${encodeURIComponent(groupId)}/join-requests/${encodeURIComponent(requestId)}/review`,
      { action }
    );
  },

  inviteGroupMembers(
    groupId: string,
    userIds: string[]
  ): Promise<{ added_user_ids: string[] }> {
    return request<{ added_user_ids: string[] }>(
      'POST',
      `/groups/${encodeURIComponent(groupId)}/invite`,
      { user_ids: userIds }
    );
  },

  updateGroupMemberRole(
    groupId: string,
    userId: string,
    role: 'admin' | 'member'
  ): Promise<{ ok: boolean }> {
    return request<{ ok: boolean }>(
      'PATCH',
      `/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(userId)}/role`,
      { role }
    );
  },

  removeGroupMember(groupId: string, userId: string): Promise<{ ok: boolean }> {
    return request<{ ok: boolean }>(
      'DELETE',
      `/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(userId)}`
    );
  },

  transferGroupOwner(
    groupId: string,
    newOwnerId: string
  ): Promise<{ ok: boolean }> {
    return request<{ ok: boolean }>(
      'POST',
      `/groups/${encodeURIComponent(groupId)}/transfer-owner`,
      { new_owner_id: newOwnerId }
    );
  },

  disbandGroup(groupId: string): Promise<{ ok: boolean }> {
    return request<{ ok: boolean }>(
      'DELETE',
      `/groups/${encodeURIComponent(groupId)}`
    );
  },

  rotateGroupKeys(
    groupId: string,
    expectedEpoch: number,
    envelopes: GroupKeyEnvelopeInput[]
  ): Promise<{ key_epoch: number; needs_key_rotation: boolean }> {
    return request<{ key_epoch: number; needs_key_rotation: boolean }>(
      'POST',
      `/groups/${encodeURIComponent(groupId)}/keys/rotate`,
      {
        expected_epoch: expectedEpoch,
        envelopes,
      }
    );
  },

  getGroupKeyEnvelopes(
    groupId: string,
    afterEpoch = 0
  ): Promise<{ envelopes: GroupKeyEnvelopeDTO[] }> {
    return request<{ envelopes: GroupKeyEnvelopeDTO[] }>(
      'GET',
      `/groups/${encodeURIComponent(groupId)}/keys/envelopes${buildQuery({
        after_epoch: afterEpoch,
      })}`
    );
  },

  // 3.5 会话、消息、已读、撤回与同步
  listConversations(): Promise<{
    conversations: ConversationSummaryDTO[];
    latest_event_id: number;
  }> {
    return request<{
      conversations: ConversationSummaryDTO[];
      latest_event_id: number;
    }>('GET', '/conversations');
  },

  listMessages(
    conversationId: string,
    params?: { before_seq?: number; after_seq?: number; limit?: number }
  ): Promise<{ messages: MessageDTO[]; has_more: boolean }> {
    const query = buildQuery({
      before_seq: params?.before_seq,
      after_seq: params?.after_seq,
      limit: params?.limit ?? 50,
    });
    return request<{ messages: MessageDTO[]; has_more: boolean }>(
      'GET',
      `/conversations/${encodeURIComponent(conversationId)}/messages${query}`
    );
  },

  sendMessage(
    conversationId: string,
    payload: SendMessageRequest
  ): Promise<{ message: MessageDTO }> {
    return request<{ message: MessageDTO }>(
      'POST',
      `/conversations/${encodeURIComponent(conversationId)}/messages`,
      payload
    );
  },

  recallMessage(
    conversationId: string,
    messageId: string
  ): Promise<{
    message_id: string;
    conversation_id: string;
    seq: number;
    status: 'recalled';
    recalled_at_ms: number;
  }> {
    return request<{
      message_id: string;
      conversation_id: string;
      seq: number;
      status: 'recalled';
      recalled_at_ms: number;
    }>(
      'POST',
      `/conversations/${encodeURIComponent(conversationId)}/messages/${encodeURIComponent(messageId)}/recall`,
      {}
    );
  },

  markRead(
    conversationId: string,
    lastReadSeq: number
  ): Promise<{
    conversation_id: string;
    last_read_seq: number;
    last_read_at_ms: number;
  }> {
    return request<{
      conversation_id: string;
      last_read_seq: number;
      last_read_at_ms: number;
    }>('POST', `/conversations/${encodeURIComponent(conversationId)}/read`, {
      last_read_seq: lastReadSeq,
    });
  },

  getMessageReaders(
    conversationId: string,
    messageId: string
  ): Promise<MessageReadersDTO> {
    return request<MessageReadersDTO>(
      'GET',
      `/conversations/${encodeURIComponent(conversationId)}/messages/${encodeURIComponent(messageId)}/readers`
    );
  },

  syncEvents(
    afterEventId: number,
    limit = 200
  ): Promise<{
    events: SyncEventDTO[];
    latest_event_id: number;
    has_more: boolean;
  }> {
    return request<{
      events: SyncEventDTO[];
      latest_event_id: number;
      has_more: boolean;
    }>('GET', `/sync${buildQuery({ after_event_id: afterEventId, limit })}`);
  },

  // 3.6 实时票据与超管治理
  getWsTicket(): Promise<{ ticket: string; expires_at_ms: number }> {
    return request<{ ticket: string; expires_at_ms: number }>('POST', '/ws/ticket', {});
  },

  listAdminUsers(params: {
    q?: string;
    status?: string;
    page?: number;
    page_size?: number;
  }): Promise<{ users: UserDTO[]; total: number }> {
    return request<{ users: UserDTO[]; total: number }>(
      'GET',
      `/admin/users${buildQuery({
        q: params.q,
        status: params.status,
        page: params.page ?? 1,
        page_size: params.page_size ?? 20,
      })}`
    );
  },

  banUser(
    userId: string,
    reason: string,
    durationMinutes?: number
  ): Promise<{ user: UserDTO }> {
    const body: { reason: string; duration_minutes?: number } = { reason };
    if (durationMinutes !== undefined && durationMinutes > 0) {
      body.duration_minutes = durationMinutes;
    }
    return request<{ user: UserDTO }>(
      'POST',
      `/admin/users/${encodeURIComponent(userId)}/ban`,
      body
    );
  },

  unbanUser(userId: string, reason = ''): Promise<{ user: UserDTO }> {
    return request<{ user: UserDTO }>(
      'POST',
      `/admin/users/${encodeURIComponent(userId)}/unban`,
      { reason }
    );
  },

  listAdminGroups(params: {
    q?: string;
    status?: string;
    page?: number;
    page_size?: number;
  }): Promise<{ groups: AdminGroupDTO[]; total: number }> {
    return request<{ groups: AdminGroupDTO[]; total: number }>(
      'GET',
      `/admin/groups${buildQuery({
        q: params.q,
        status: params.status,
        page: params.page ?? 1,
        page_size: params.page_size ?? 20,
      })}`
    );
  },

  banGroup(groupId: string, reason: string): Promise<{ group: AdminGroupDTO }> {
    return request<{ group: AdminGroupDTO }>(
      'POST',
      `/admin/groups/${encodeURIComponent(groupId)}/ban`,
      { reason }
    );
  },

  unbanGroup(groupId: string, reason = ''): Promise<{ group: AdminGroupDTO }> {
    return request<{ group: AdminGroupDTO }>(
      'POST',
      `/admin/groups/${encodeURIComponent(groupId)}/unban`,
      { reason }
    );
  },

  listAuditLogs(params: {
    page?: number;
    page_size?: number;
  }): Promise<{ logs: AuditLogDTO[]; total: number }> {
    return request<{ logs: AuditLogDTO[]; total: number }>(
      'GET',
      `/admin/audit-logs${buildQuery({
        page: params.page ?? 1,
        page_size: params.page_size ?? 50,
      })}`
    );
  },
};
