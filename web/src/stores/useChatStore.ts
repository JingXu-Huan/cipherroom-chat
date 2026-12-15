import { create } from 'zustand';
import { apiClient, formatErrorMessage, isApiError } from '../api/client';
import type {
  ConversationSummaryDTO,
  DmKeyMeta,
  FriendDTO,
  FriendRequestDTO,
  GroupDetailDTO,
  GroupJoinPolicy,
  GroupJoinRequestDTO,
  KeyBundleDTO,
  MemberReadStateDTO,
  MessageDTO,
  SyncEventDTO,
  WsFrame,
} from '../api/types';
import { cryptoService, validateMessageBody } from '../crypto';
import { localStorageService } from '../storage';
import { generateUuid } from '../utils/format';
import { notifications } from '../utils/notifications';
import { sound } from '../utils/sound';
import { wsClient, type WsConnectionStatus } from '../ws/client';
import { useAuthStore } from './useAuthStore';
import { toast } from './useToastStore';

export interface DecryptedMessage {
  id: string;
  conversation_id: string;
  seq: number;
  client_msg_id: string;
  sender_id: string;
  msg_type: 'text';
  key_epoch: number;
  key_meta: DmKeyMeta | null;
  status: 'normal' | 'recalled';
  created_at_ms: number;
  recalled_at_ms: number | null;
  plaintext: string | null;
  decryptError: string | null;
}

export interface ConversationPreview {
  text: string;
  isRecalled: boolean;
  isError: boolean;
}

export interface KnownUserProfile {
  username: string;
  display_name: string;
}

interface ChatState {
  wsStatus: WsConnectionStatus;
  initialized: boolean;
  loadingInitial: boolean;
  conversations: ConversationSummaryDTO[];
  conversationPreviews: Record<string, ConversationPreview>;
  activeConversationId: string | null;
  messagesByConv: Record<string, DecryptedMessage[]>;
  hasMoreByConv: Record<string, boolean>;
  loadingMessagesByConv: Record<string, boolean>;

  friends: FriendDTO[];
  incomingRequests: FriendRequestDTO[];
  outgoingRequests: FriendRequestDTO[];

  groupDetails: Record<string, GroupDetailDTO>;
  groupJoinRequests: Record<string, GroupJoinRequestDTO[]>;

  keyBundles: Record<string, KeyBundleDTO>;
  keyChangedAlerts: Record<string, boolean>;
  groupKeys: Record<string, Record<number, string>>;
  userProfiles: Record<string, KnownUserProfile>;
  latestEventId: number;
  rotatingGroups: Record<string, boolean>;

  setWsStatus: (status: WsConnectionStatus) => void;
  resetStore: () => void;
  bootstrapChat: () => Promise<void>;
  refreshConversations: () => Promise<void>;
  refreshFriendsAndRequests: () => Promise<void>;
  selectConversation: (conversationId: string | null) => Promise<void>;
  loadMoreMessages: (conversationId: string) => Promise<void>;
  sendMessage: (conversationId: string, rawBody: string) => Promise<void>;
  recallMessage: (conversationId: string, messageId: string) => Promise<void>;
  reportRead: (conversationId: string, seq: number) => void;

  ensureKeyBundles: (
    userIds: string[],
    forceRefresh?: boolean
  ) => Promise<Record<string, KeyBundleDTO>>;
  dismissKeyChangedAlert: (userId: string) => void;
  computeSafetyNumberForPeer: (
    peerId: string
  ) => Promise<{ safetyNumber: string; peerBundle: KeyBundleDTO }>;

  ensureGroupKeys: (groupId: string, minEpoch?: number) => Promise<Record<number, string>>;
  rotateGroupKey: (groupId: string) => Promise<{ epoch: number; groupKeyB64: string }>;

  loadGroupDetail: (groupId: string) => Promise<GroupDetailDTO>;
  loadGroupJoinRequests: (groupId: string) => Promise<GroupJoinRequestDTO[]>;
  createGroup: (params: {
    name: string;
    description: string;
    joinPolicy: GroupJoinPolicy;
    memberIds: string[];
  }) => Promise<GroupDetailDTO>;
  updateGroupInfo: (
    groupId: string,
    payload: { name?: string; description?: string; join_policy?: GroupJoinPolicy }
  ) => Promise<void>;
  joinGroupById: (
    groupId: string,
    note?: string
  ) => Promise<{ joined: boolean }>;
  reviewJoinRequest: (
    groupId: string,
    reqId: string,
    action: 'accept' | 'reject'
  ) => Promise<void>;
  inviteToGroup: (groupId: string, userIds: string[]) => Promise<void>;
  updateMemberRole: (
    groupId: string,
    userId: string,
    role: 'admin' | 'member'
  ) => Promise<void>;
  removeOrLeaveGroup: (groupId: string, userId: string) => Promise<void>;
  transferOwner: (groupId: string, newOwnerId: string) => Promise<void>;
  disbandGroup: (groupId: string) => Promise<void>;

  sendFriendRequest: (toUserId: string, note?: string) => Promise<void>;
  respondFriendRequest: (
    requestId: string,
    action: 'accept' | 'reject' | 'cancel'
  ) => Promise<string | undefined>;
  removeFriend: (friendId: string) => Promise<void>;
  updateFriendRemark: (friendId: string, remark: string) => Promise<void>;

  handleWsFrame: (frame: WsFrame) => Promise<void>;
  syncAfterReconnect: () => Promise<void>;
}

const readDebounceTimers = new Map<string, ReturnType<typeof setTimeout>>();
const pendingReadSeqs = new Map<string, number>();

function clearAllReadTimers(): void {
  for (const timer of readDebounceTimers.values()) {
    clearTimeout(timer);
  }
  readDebounceTimers.clear();
  pendingReadSeqs.clear();
}

function asRecord(value: unknown): Record<string, unknown> {
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return {};
}

function readString(obj: Record<string, unknown>, key: string): string | null {
  const v = obj[key];
  return typeof v === 'string' ? v : null;
}

function readNumber(obj: Record<string, unknown>, key: string): number | null {
  const v = obj[key];
  return typeof v === 'number' && Number.isFinite(v) ? v : null;
}

function readBoolean(obj: Record<string, unknown>, key: string): boolean | null {
  const v = obj[key];
  return typeof v === 'boolean' ? v : null;
}

function mergeMessages(
  existing: DecryptedMessage[],
  incoming: DecryptedMessage[]
): DecryptedMessage[] {
  const map = new Map<string, DecryptedMessage>();
  for (const m of existing) {
    map.set(m.id, m);
  }
  for (const m of incoming) {
    const prev = map.get(m.id);
    if (prev && prev.status === 'recalled') {
      map.set(m.id, { ...m, status: 'recalled', plaintext: null, decryptError: null });
    } else {
      map.set(m.id, m);
    }
  }
  return Array.from(map.values()).sort((a, b) => a.seq - b.seq);
}

function sortConversations(list: ConversationSummaryDTO[]): ConversationSummaryDTO[] {
  return [...list].sort((a, b) => b.updated_at_ms - a.updated_at_ms);
}

function updateReadStateArray(
  states: MemberReadStateDTO[],
  userId: string,
  lastReadSeq: number,
  readAtMs: number
): MemberReadStateDTO[] {
  let found = false;
  const next = states.map((item) => {
    if (item.user_id !== userId) return item;
    found = true;
    const mergedSeq = Math.max(item.last_read_seq, lastReadSeq);
    return {
      ...item,
      last_read_seq: mergedSeq,
      last_read_at_ms: mergedSeq > item.last_read_seq ? readAtMs : item.last_read_at_ms,
    };
  });
  if (!found) {
    next.push({
      user_id: userId,
      last_read_seq: lastReadSeq,
      last_read_at_ms: readAtMs,
    });
  }
  return next;
}

function buildPreviewFromMessage(msg: DecryptedMessage): ConversationPreview {
  if (msg.status === 'recalled') {
    return { text: '消息已撤回', isRecalled: true, isError: false };
  }
  if (msg.decryptError) {
    return { text: '[无法解密的历史消息]', isRecalled: false, isError: true };
  }
  return {
    text: msg.plaintext ?? '',
    isRecalled: false,
    isError: false,
  };
}

export const useChatStore = create<ChatState>((set, get) => {
  async function decryptSingleMessage(
    conv: ConversationSummaryDTO,
    msg: MessageDTO
  ): Promise<DecryptedMessage> {
    const base: DecryptedMessage = {
      id: msg.id,
      conversation_id: msg.conversation_id,
      seq: msg.seq,
      client_msg_id: msg.client_msg_id,
      sender_id: msg.sender_id,
      msg_type: msg.msg_type,
      key_epoch: msg.key_epoch,
      key_meta: msg.key_meta,
      status: msg.status,
      created_at_ms: msg.created_at_ms,
      recalled_at_ms: msg.recalled_at_ms,
      plaintext: null,
      decryptError: null,
    };

    if (msg.status === 'recalled') {
      return base;
    }

    try {
      const cached = await localStorageService.getCachedMessage(msg.id);
      if (cached && !cached.recalled) {
        return { ...base, plaintext: cached.body };
      }
    } catch {
      // Ignore cache read error and proceed with live decryption
    }

    if (!msg.ciphertext_b64 || !msg.nonce_b64 || !msg.msg_salt_b64) {
      return { ...base, decryptError: '密文数据缺失，无法解密' };
    }

    const myIdentity = useAuthStore.getState().localIdentity;
    if (!myIdentity) {
      return { ...base, decryptError: '本地私钥未解锁' };
    }

    try {
      if (conv.type === 'direct') {
        const peerId = conv.peer?.user_id;
        if (!peerId || !msg.key_meta) {
          return { ...base, decryptError: '单聊加密元数据缺失' };
        }
        const myExpectedVer =
          msg.sender_id === myIdentity.user_id
            ? msg.key_meta.sender_key_version
            : msg.key_meta.peer_key_version;
        const peerExpectedVer =
          msg.sender_id === myIdentity.user_id
            ? msg.key_meta.peer_key_version
            : msg.key_meta.sender_key_version;

        if (myIdentity.key_version !== myExpectedVer) {
          return {
            ...base,
            decryptError: '本端密钥已重置变更，无法解密旧密钥历史消息',
          };
        }

        let bundles = await get().ensureKeyBundles([peerId]);
        let peerBundle = bundles[peerId];
        if (!peerBundle || peerBundle.key_version < peerExpectedVer) {
          bundles = await get().ensureKeyBundles([peerId], true);
          peerBundle = bundles[peerId];
        }
        if (!peerBundle) {
          return { ...base, decryptError: '无法获取对方已签名公钥' };
        }
        if (peerBundle.key_version !== peerExpectedVer) {
          return {
            ...base,
            decryptError: '对方密钥版本已变更，无法解密旧版本消息',
          };
        }

        const payload = await cryptoService.decryptDirectMessage({
          myIdentity,
          peerBundle,
          conversationId: conv.id,
          senderId: msg.sender_id,
          clientMsgId: msg.client_msg_id,
          keyMeta: msg.key_meta,
          ciphertextB64: msg.ciphertext_b64,
          nonceB64: msg.nonce_b64,
          msgSaltB64: msg.msg_salt_b64,
        });

        await localStorageService.saveCachedMessage({
          message_id: msg.id,
          conversation_id: conv.id,
          seq: msg.seq,
          body: payload.body,
          recalled: false,
          saved_at_ms: Date.now(),
        });

        return { ...base, plaintext: payload.body };
      }

      // Group message decryption
      const epoch = msg.key_epoch;
      if (epoch <= 0) {
        return { ...base, decryptError: '无效的群密钥纪元' };
      }
      const groupKeys = await get().ensureGroupKeys(conv.id, epoch);
      const groupKeyB64 = groupKeys[epoch];
      if (!groupKeyB64) {
        return {
          ...base,
          decryptError: '无该纪元群密钥（入群前历史消息或密钥已变更），无法解密',
        };
      }

      const payload = await cryptoService.decryptGroupMessage({
        groupKeyB64,
        groupId: conv.id,
        epoch,
        senderId: msg.sender_id,
        clientMsgId: msg.client_msg_id,
        ciphertextB64: msg.ciphertext_b64,
        nonceB64: msg.nonce_b64,
        msgSaltB64: msg.msg_salt_b64,
      });

      await localStorageService.saveCachedMessage({
        message_id: msg.id,
        conversation_id: conv.id,
        seq: msg.seq,
        body: payload.body,
        recalled: false,
        saved_at_ms: Date.now(),
      });

      return { ...base, plaintext: payload.body };
    } catch {
      return {
        ...base,
        decryptError: '密文验签或解密失败（密钥可能已变更）',
      };
    }
  }

  async function advanceCursor(eventId: number | null): Promise<void> {
    if (eventId === null || eventId <= get().latestEventId) return;
    set({ latestEventId: eventId });
    const userId = useAuthStore.getState().user?.id;
    if (userId) {
      try {
        await localStorageService.setSyncCursor(userId, eventId);
      } catch {
        // Ignore IndexedDB cursor write error
      }
    }
  }

  async function applyControlEvent(
    eventType: string,
    payload: Record<string, unknown>,
    fallbackConvId?: string,
    eventId?: number | null
  ): Promise<void> {
    if (eventId !== undefined) {
      await advanceCursor(eventId);
    }

    const myId = useAuthStore.getState().user?.id;

    switch (eventType) {
      case 'message.recalled': {
        const convId = readString(payload, 'conversation_id') ?? fallbackConvId;
        const messageId = readString(payload, 'message_id');
        const recalledAt = readNumber(payload, 'recalled_at_ms') ?? Date.now();
        if (!convId || !messageId) return;

        try {
          await localStorageService.eraseRecalledMessage(messageId);
        } catch {
          // best-effort erase
        }

        set((state) => {
          const existing = state.messagesByConv[convId];
          const nextMsgs = existing
            ? existing.map((m) =>
                m.id === messageId
                  ? {
                      ...m,
                      status: 'recalled' as const,
                      recalled_at_ms: recalledAt,
                      plaintext: null,
                      decryptError: null,
                    }
                  : m
              )
            : existing;

          const nextPreviews = { ...state.conversationPreviews };
          const nextConvs = state.conversations.map((c) => {
            if (c.id !== convId) return c;
            if (c.last_message?.id === messageId) {
              nextPreviews[convId] = {
                text: '消息已撤回',
                isRecalled: true,
                isError: false,
              };
              return {
                ...c,
                last_message: {
                  ...c.last_message,
                  status: 'recalled' as const,
                  recalled_at_ms: recalledAt,
                  ciphertext_b64: null,
                  nonce_b64: null,
                  msg_salt_b64: null,
                  key_meta: null,
                },
              };
            }
            return c;
          });

          return {
            messagesByConv: nextMsgs
              ? { ...state.messagesByConv, [convId]: nextMsgs }
              : state.messagesByConv,
            conversations: nextConvs,
            conversationPreviews: nextPreviews,
          };
        });
        break;
      }

      case 'read.receipt': {
        const convId = readString(payload, 'conversation_id') ?? fallbackConvId;
        const userId = readString(payload, 'user_id');
        const lastReadSeq = readNumber(payload, 'last_read_seq');
        const readAtMs = readNumber(payload, 'read_at_ms') ?? Date.now();
        if (!convId || !userId || lastReadSeq === null) return;

        set((state) => {
          const nextConvs = state.conversations.map((c) => {
            if (c.id !== convId) return c;
            const nextReadStates = updateReadStateArray(
              c.members_read_state,
              userId,
              lastReadSeq,
              readAtMs
            );
            const isSelf = userId === myId;
            const nextMyRead = isSelf
              ? Math.max(c.my_last_read_seq, lastReadSeq)
              : c.my_last_read_seq;
            const nextUnread = isSelf
              ? Math.max(0, c.last_seq - nextMyRead)
              : c.unread_count;
            return {
              ...c,
              my_last_read_seq: nextMyRead,
              unread_count: nextUnread,
              members_read_state: nextReadStates,
            };
          });

          const detail = state.groupDetails[convId];
          const nextDetails = detail
            ? {
                ...state.groupDetails,
                [convId]: {
                  ...detail,
                  members: detail.members.map((m) =>
                    m.user_id === userId
                      ? {
                          ...m,
                          last_read_seq: Math.max(m.last_read_seq, lastReadSeq),
                          last_read_at_ms: readAtMs,
                        }
                      : m
                  ),
                },
              }
            : state.groupDetails;

          return {
            conversations: nextConvs,
            groupDetails: nextDetails,
          };
        });
        break;
      }

      case 'group.key_rotation_required': {
        const groupId = readString(payload, 'group_id') ?? fallbackConvId;
        if (!groupId) return;
        set((state) => ({
          conversations: state.conversations.map((c) =>
            c.id === groupId && c.group
              ? { ...c, group: { ...c.group, needs_key_rotation: true } }
              : c
          ),
          groupDetails: state.groupDetails[groupId]
            ? {
                ...state.groupDetails,
                [groupId]: {
                  ...state.groupDetails[groupId],
                  needs_key_rotation: true,
                },
              }
            : state.groupDetails,
        }));
        break;
      }

      case 'group.key_rotated': {
        const groupId = readString(payload, 'group_id') ?? fallbackConvId;
        const keyEpoch = readNumber(payload, 'key_epoch');
        if (!groupId) return;
        set((state) => ({
          conversations: state.conversations.map((c) =>
            c.id === groupId && c.group
              ? {
                  ...c,
                  group: {
                    ...c.group,
                    current_key_epoch: keyEpoch ?? c.group.current_key_epoch,
                    needs_key_rotation: false,
                  },
                }
              : c
          ),
          groupDetails: state.groupDetails[groupId]
            ? {
                ...state.groupDetails,
                [groupId]: {
                  ...state.groupDetails[groupId],
                  current_key_epoch:
                    keyEpoch ?? state.groupDetails[groupId].current_key_epoch,
                  needs_key_rotation: false,
                },
              }
            : state.groupDetails,
        }));
        if (keyEpoch !== null) {
          void get().ensureGroupKeys(groupId, keyEpoch);
        }
        break;
      }

      case 'group.banned': {
        const groupId = readString(payload, 'group_id') ?? fallbackConvId;
        const reason = readString(payload, 'reason') ?? '违反群组管理规范';
        if (!groupId) return;
        set((state) => ({
          conversations: state.conversations.map((c) =>
            c.id === groupId && c.group
              ? {
                  ...c,
                  group: { ...c.group, status: 'banned', ban_reason: reason },
                }
              : c
          ),
          groupDetails: state.groupDetails[groupId]
            ? {
                ...state.groupDetails,
                [groupId]: {
                  ...state.groupDetails[groupId],
                  status: 'banned',
                  ban_reason: reason,
                },
              }
            : state.groupDetails,
        }));
        toast.warning(`群组已被超级管理员封禁：${reason}`, '群组状态变更');
        break;
      }

      case 'group.unbanned': {
        const groupId = readString(payload, 'group_id') ?? fallbackConvId;
        if (!groupId) return;
        set((state) => ({
          conversations: state.conversations.map((c) =>
            c.id === groupId && c.group
              ? {
                  ...c,
                  group: { ...c.group, status: 'active', ban_reason: null },
                }
              : c
          ),
          groupDetails: state.groupDetails[groupId]
            ? {
                ...state.groupDetails,
                [groupId]: {
                  ...state.groupDetails[groupId],
                  status: 'active',
                  ban_reason: null,
                },
              }
            : state.groupDetails,
        }));
        toast.info('群组已由超级管理员解封，恢复正常收发');
        break;
      }

      case 'group.updated':
      case 'group.member_changed': {
        const groupId = readString(payload, 'group_id') ?? fallbackConvId;
        const needsRot = readBoolean(payload, 'needs_key_rotation');
        if (groupId && needsRot) {
          set((state) => ({
            conversations: state.conversations.map((c) =>
              c.id === groupId && c.group
                ? { ...c, group: { ...c.group, needs_key_rotation: true } }
                : c
            ),
          }));
        }
        await get().refreshConversations();
        if (groupId && get().groupDetails[groupId]) {
          try {
            await get().loadGroupDetail(groupId);
          } catch {
            // User might have been removed from the group
          }
        }
        break;
      }

      default:
        break;
    }
  }

  return {
    wsStatus: 'disconnected',
    initialized: false,
    loadingInitial: false,
    conversations: [],
    conversationPreviews: {},
    activeConversationId: null,
    messagesByConv: {},
    hasMoreByConv: {},
    loadingMessagesByConv: {},
    friends: [],
    incomingRequests: [],
    outgoingRequests: [],
    groupDetails: {},
    groupJoinRequests: {},
    keyBundles: {},
    keyChangedAlerts: {},
    groupKeys: {},
    userProfiles: {},
    latestEventId: 0,
    rotatingGroups: {},

    setWsStatus: (wsStatus) => set({ wsStatus }),

    resetStore: () => {
      clearAllReadTimers();
      set({
        wsStatus: 'disconnected',
        initialized: false,
        loadingInitial: false,
        conversations: [],
        conversationPreviews: {},
        activeConversationId: null,
        messagesByConv: {},
        hasMoreByConv: {},
        loadingMessagesByConv: {},
        friends: [],
        incomingRequests: [],
        outgoingRequests: [],
        groupDetails: {},
        groupJoinRequests: {},
        keyBundles: {},
        keyChangedAlerts: {},
        groupKeys: {},
        userProfiles: {},
        latestEventId: 0,
        rotatingGroups: {},
      });
    },

    bootstrapChat: async () => {
      const user = useAuthStore.getState().user;
      if (!user) return;
      set({ loadingInitial: true });
      try {
        const storedCursor = await localStorageService.getSyncCursor(user.id);
        set({
          latestEventId: storedCursor,
          userProfiles: {
            ...get().userProfiles,
            [user.id]: {
              username: user.username,
              display_name: user.display_name,
            },
          },
        });
        await Promise.all([
          get().refreshConversations(),
          get().refreshFriendsAndRequests(),
        ]);
        set({ initialized: true, loadingInitial: false });
      } catch (err: unknown) {
        set({ loadingInitial: false });
        toast.error(formatErrorMessage(err, '初始化聊天数据失败'));
      }
    },

    refreshConversations: async () => {
      const { conversations, latest_event_id } = await apiClient.listConversations();
      const sorted = sortConversations(conversations);

      const nextProfiles = { ...get().userProfiles };
      for (const c of sorted) {
        if (c.peer) {
          nextProfiles[c.peer.user_id] = {
            username: c.peer.username,
            display_name: c.peer.display_name,
          };
        }
      }

      set({
        conversations: sorted,
        userProfiles: nextProfiles,
      });

      await advanceCursor(latest_event_id);

      // Decrypt conversation list previews asynchronously
      void Promise.all(
        sorted.map(async (conv) => {
          if (!conv.last_message) return;
          const decrypted = await decryptSingleMessage(conv, conv.last_message);
          const preview = buildPreviewFromMessage(decrypted);
          set((state) => ({
            conversationPreviews: {
              ...state.conversationPreviews,
              [conv.id]: preview,
            },
          }));
        })
      );
    },

    refreshFriendsAndRequests: async () => {
      const [friendsRes, reqsRes] = await Promise.all([
        apiClient.listFriends(),
        apiClient.listFriendRequests(),
      ]);

      const nextProfiles = { ...get().userProfiles };
      for (const f of friendsRes.friends) {
        nextProfiles[f.user_id] = {
          username: f.username,
          display_name: f.display_name,
        };
      }

      set({
        friends: friendsRes.friends,
        incomingRequests: reqsRes.incoming,
        outgoingRequests: reqsRes.outgoing,
        userProfiles: nextProfiles,
      });
    },

    selectConversation: async (conversationId) => {
      set({ activeConversationId: conversationId });
      if (!conversationId) return;

      const conv = get().conversations.find((c) => c.id === conversationId);
      if (!conv) return;

      // For group conversations, also load group detail for member display names & permissions
      if (conv.type === 'group') {
        void get().loadGroupDetail(conv.id).catch(() => {
          // ignore transient failure
        });
      }

      const existingMsgs = get().messagesByConv[conversationId];
      if (!existingMsgs || existingMsgs.length === 0) {
        set((state) => ({
          loadingMessagesByConv: {
            ...state.loadingMessagesByConv,
            [conversationId]: true,
          },
        }));
        try {
          const { messages, has_more } = await apiClient.listMessages(conversationId, {
            limit: 50,
          });
          const decrypted = await Promise.all(
            messages.map((m) => decryptSingleMessage(conv, m))
          );
          const sorted = mergeMessages([], decrypted);
          set((state) => ({
            messagesByConv: {
              ...state.messagesByConv,
              [conversationId]: sorted,
            },
            hasMoreByConv: {
              ...state.hasMoreByConv,
              [conversationId]: has_more,
            },
            loadingMessagesByConv: {
              ...state.loadingMessagesByConv,
              [conversationId]: false,
            },
          }));
          if (sorted.length > 0) {
            const latestSeq = sorted[sorted.length - 1].seq;
            get().reportRead(conversationId, latestSeq);
          }
        } catch (err: unknown) {
          set((state) => ({
            loadingMessagesByConv: {
              ...state.loadingMessagesByConv,
              [conversationId]: false,
            },
          }));
          toast.error(formatErrorMessage(err, '加载历史消息失败'));
        }
      } else {
        const latestSeq = existingMsgs[existingMsgs.length - 1].seq;
        get().reportRead(conversationId, latestSeq);
      }
    },

    loadMoreMessages: async (conversationId) => {
      const state = get();
      if (state.loadingMessagesByConv[conversationId]) return;
      if (state.hasMoreByConv[conversationId] === false) return;

      const conv = state.conversations.find((c) => c.id === conversationId);
      const current = state.messagesByConv[conversationId] ?? [];
      if (!conv || current.length === 0) return;

      const oldestSeq = current[0].seq;
      set((s) => ({
        loadingMessagesByConv: {
          ...s.loadingMessagesByConv,
          [conversationId]: true,
        },
      }));
      try {
        const { messages, has_more } = await apiClient.listMessages(conversationId, {
          before_seq: oldestSeq,
          limit: 50,
        });
        const decrypted = await Promise.all(
          messages.map((m) => decryptSingleMessage(conv, m))
        );
        set((s) => ({
          messagesByConv: {
            ...s.messagesByConv,
            [conversationId]: mergeMessages(s.messagesByConv[conversationId] ?? [], decrypted),
          },
          hasMoreByConv: {
            ...s.hasMoreByConv,
            [conversationId]: has_more,
          },
          loadingMessagesByConv: {
            ...s.loadingMessagesByConv,
            [conversationId]: false,
          },
        }));
      } catch (err: unknown) {
        set((s) => ({
          loadingMessagesByConv: {
            ...s.loadingMessagesByConv,
            [conversationId]: false,
          },
        }));
        toast.error(formatErrorMessage(err, '加载更早消息失败'));
      }
    },

    ensureKeyBundles: async (userIds, forceRefresh = false) => {
      const uniqueIds = Array.from(new Set(userIds.filter(Boolean)));
      const result: Record<string, KeyBundleDTO> = {};
      const missing: string[] = [];

      const memBundles = get().keyBundles;
      for (const uid of uniqueIds) {
        if (!forceRefresh && memBundles[uid]) {
          result[uid] = memBundles[uid];
          continue;
        }
        if (!forceRefresh) {
          const cached = await localStorageService.getKeyBundle(uid);
          if (cached) {
            const valid = await cryptoService.verifyKeyBundle(cached);
            if (valid) {
              result[uid] = cached;
              continue;
            }
          }
        }
        missing.push(uid);
      }

      if (missing.length > 0) {
        const { bundles } = await apiClient.getKeyBundlesBatch(missing);
        const verifiedToSave: KeyBundleDTO[] = [];
        const newAlerts: Record<string, boolean> = {};
        const newProfiles: Record<string, KnownUserProfile> = {};

        for (const bundle of bundles) {
          const valid = await cryptoService.verifyKeyBundle(bundle);
          if (!valid) {
            toast.error(
              `用户 @${bundle.username} 的公钥签名校验失败，已拒绝使用！`,
              '安全告警'
            );
            continue;
          }
          const prev =
            memBundles[bundle.user_id] ??
            (await localStorageService.getKeyBundle(bundle.user_id));
          if (
            prev &&
            (prev.identity_sign_pub_b64 !== bundle.identity_sign_pub_b64 ||
              prev.identity_dh_pub_b64 !== bundle.identity_dh_pub_b64)
          ) {
            newAlerts[bundle.user_id] = true;
          }
          result[bundle.user_id] = bundle;
          verifiedToSave.push(bundle);
          newProfiles[bundle.user_id] = {
            username: bundle.username,
            display_name: bundle.display_name,
          };
        }

        if (verifiedToSave.length > 0) {
          await localStorageService.saveKeyBundles(verifiedToSave);
          set((state) => {
            const merged = { ...state.keyBundles };
            for (const b of verifiedToSave) {
              merged[b.user_id] = b;
            }
            return {
              keyBundles: merged,
              keyChangedAlerts: { ...state.keyChangedAlerts, ...newAlerts },
              userProfiles: { ...state.userProfiles, ...newProfiles },
            };
          });
        }
      } else if (Object.keys(result).length > 0) {
        set((state) => ({
          keyBundles: { ...state.keyBundles, ...result },
        }));
      }

      return result;
    },

    dismissKeyChangedAlert: (userId) => {
      set((state) => {
        const next = { ...state.keyChangedAlerts };
        delete next[userId];
        return { keyChangedAlerts: next };
      });
    },

    computeSafetyNumberForPeer: async (peerId) => {
      const myIdentity = useAuthStore.getState().localIdentity;
      if (!myIdentity) {
        throw new Error('本地密钥未解锁');
      }
      const bundles = await get().ensureKeyBundles([peerId], true);
      const peerBundle = bundles[peerId];
      if (!peerBundle) {
        throw new Error('无法获取对方的有效公钥包');
      }
      const safetyNumber = await cryptoService.computeSafetyNumber(
        {
          user_id: myIdentity.user_id,
          identity_sign_pub_b64: myIdentity.ik_sign_pub_b64,
          identity_dh_pub_b64: myIdentity.ik_dh_pub_b64,
        },
        {
          user_id: peerBundle.user_id,
          identity_sign_pub_b64: peerBundle.identity_sign_pub_b64,
          identity_dh_pub_b64: peerBundle.identity_dh_pub_b64,
        }
      );
      return { safetyNumber, peerBundle };
    },

    ensureGroupKeys: async (groupId, minEpoch) => {
      const myIdentity = useAuthStore.getState().localIdentity;
      let cachedMap: Record<number, string> = {
        ...(get().groupKeys[groupId] ?? {}),
      };

      if (Object.keys(cachedMap).length === 0) {
        const fromDb = await localStorageService.getAllGroupKeys(groupId);
        cachedMap = { ...fromDb, ...cachedMap };
      }

      if (minEpoch !== undefined && minEpoch > 0 && cachedMap[minEpoch]) {
        set((state) => ({
          groupKeys: { ...state.groupKeys, [groupId]: cachedMap },
        }));
        return cachedMap;
      }

      if (!myIdentity) return cachedMap;

      const epochs = Object.keys(cachedMap)
        .map((k) => Number(k))
        .filter((n) => Number.isFinite(n));
      const maxCached = epochs.length > 0 ? Math.max(...epochs) : 0;
      const afterEpoch =
        minEpoch !== undefined && minEpoch <= maxCached ? 0 : maxCached;

      try {
        const { envelopes } = await apiClient.getGroupKeyEnvelopes(groupId, afterEpoch);
        if (envelopes.length > 0) {
          const senderIds = envelopes.map((e) => e.sender_user_id);
          const senderBundles = await get().ensureKeyBundles(senderIds);

          for (const env of envelopes) {
            if (env.recipient_user_id !== myIdentity.user_id) continue;
            if (cachedMap[env.key_epoch]) continue;
            if (env.recipient_key_version !== myIdentity.key_version) continue;

            const senderBundle = senderBundles[env.sender_user_id];
            if (!senderBundle) continue;

            try {
              const gkB64 = await cryptoService.openGroupKeyEnvelope({
                myIdentity,
                senderBundle,
                envelope: env,
              });
              cachedMap[env.key_epoch] = gkB64;
              await localStorageService.saveGroupKey(groupId, env.key_epoch, gkB64);
            } catch {
              // Envelope signature/decryption failed (e.g., mismatched key version)
            }
          }
        }
      } catch {
        // Ignore network error; return what we have cached
      }

      set((state) => ({
        groupKeys: { ...state.groupKeys, [groupId]: cachedMap },
      }));
      return cachedMap;
    },

    rotateGroupKey: async (groupId) => {
      const myIdentity = useAuthStore.getState().localIdentity;
      if (!myIdentity) {
        throw new Error('本地密钥未解锁，无法轮换群密钥');
      }

      set((state) => ({
        rotatingGroups: { ...state.rotatingGroups, [groupId]: true },
      }));

      try {
        const { group } = await apiClient.getGroup(groupId);
        set((state) => ({
          groupDetails: { ...state.groupDetails, [groupId]: group },
        }));

        const memberIds = group.members.map((m) => m.user_id);
        const bundlesMap = await get().ensureKeyBundles(memberIds, true);
        const memberBundles: KeyBundleDTO[] = [];
        const uninitializedMembers: string[] = [];

        for (const member of group.members) {
          const bundle = bundlesMap[member.user_id];
          if (!bundle) {
            uninitializedMembers.push(member.display_name || member.username);
          } else {
            memberBundles.push(bundle);
          }
        }

        if (uninitializedMembers.length > 0) {
          throw new Error(
            `以下群成员尚未完成密钥初始化，无法完成全员密钥分发：${uninitializedMembers.join('、')}`
          );
        }

        const expectedEpoch = group.current_key_epoch;
        const newEpoch = expectedEpoch + 1;
        const { groupKeyB64, envelopes } =
          await cryptoService.createGroupKeyAndEnvelopes({
            myIdentity,
            groupId,
            epoch: newEpoch,
            memberBundles,
          });

        try {
          const res = await apiClient.rotateGroupKeys(
            groupId,
            expectedEpoch,
            envelopes
          );
          await localStorageService.saveGroupKey(groupId, res.key_epoch, groupKeyB64);
          set((state) => ({
            groupKeys: {
              ...state.groupKeys,
              [groupId]: {
                ...(state.groupKeys[groupId] ?? {}),
                [res.key_epoch]: groupKeyB64,
              },
            },
            conversations: state.conversations.map((c) =>
              c.id === groupId && c.group
                ? {
                    ...c,
                    group: {
                      ...c.group,
                      current_key_epoch: res.key_epoch,
                      needs_key_rotation: res.needs_key_rotation,
                    },
                  }
                : c
            ),
            groupDetails: state.groupDetails[groupId]
              ? {
                  ...state.groupDetails,
                  [groupId]: {
                    ...state.groupDetails[groupId],
                    current_key_epoch: res.key_epoch,
                    needs_key_rotation: res.needs_key_rotation,
                  },
                }
              : state.groupDetails,
          }));
          return { epoch: res.key_epoch, groupKeyB64 };
        } catch (err: unknown) {
          if (isApiError(err) && err.code === 'CONFLICT') {
            // Another member rotated concurrently; fetch the latest group epoch & envelope
            const refreshed = await apiClient.getGroup(groupId);
            const latestEpoch = refreshed.group.current_key_epoch;
            const keys = await get().ensureGroupKeys(groupId, latestEpoch);
            const existingKey = keys[latestEpoch];
            set((state) => ({
              groupDetails: { ...state.groupDetails, [groupId]: refreshed.group },
              conversations: state.conversations.map((c) =>
                c.id === groupId && c.group
                  ? {
                      ...c,
                      group: {
                        ...c.group,
                        current_key_epoch: latestEpoch,
                        needs_key_rotation: refreshed.group.needs_key_rotation,
                      },
                    }
                  : c
              ),
            }));
            if (existingKey && !refreshed.group.needs_key_rotation) {
              return { epoch: latestEpoch, groupKeyB64: existingKey };
            }
          }
          throw err;
        }
      } finally {
        set((state) => {
          const next = { ...state.rotatingGroups };
          delete next[groupId];
          return { rotatingGroups: next };
        });
      }
    },

    sendMessage: async (conversationId, rawBody) => {
      const validation = validateMessageBody(rawBody);
      if (!validation.ok) {
        toast.warning(validation.error ?? '消息内容不合法');
        throw new Error(validation.error ?? '消息内容不合法');
      }

      const myIdentity = useAuthStore.getState().localIdentity;
      if (!myIdentity) {
        throw new Error('本地密钥未解锁');
      }

      const conv = get().conversations.find((c) => c.id === conversationId);
      if (!conv) {
        throw new Error('会话不存在');
      }

      let sentDto: MessageDTO | null = null;

      if (conv.type === 'direct') {
        const peerId = conv.peer?.user_id;
        if (!peerId) throw new Error('单聊对象信息缺失');
        const bundles = await get().ensureKeyBundles([peerId]);
        const peerBundle = bundles[peerId];
        if (!peerBundle) {
          throw new Error('无法获取对方已签名公钥，请确认对方已完成密钥初始化');
        }

        const clientMsgId = generateUuid();
        const encrypted = await cryptoService.encryptDirectMessage({
          myIdentity,
          peerBundle,
          conversationId,
          clientMsgId,
          body: validation.trimmed,
        });

        const res = await apiClient.sendMessage(conversationId, {
          client_msg_id: clientMsgId,
          msg_type: 'text',
          key_epoch: 0,
          key_meta: encrypted.key_meta,
          ciphertext_b64: encrypted.ciphertext_b64,
          nonce_b64: encrypted.nonce_b64,
          msg_salt_b64: encrypted.msg_salt_b64,
        });
        sentDto = res.message;
      } else {
        // Group send with automatic key rotation retry loop
        for (let attempt = 0; attempt < 2; attempt++) {
          const freshConv =
            get().conversations.find((c) => c.id === conversationId) ?? conv;
          let epoch = freshConv.group?.current_key_epoch ?? 0;
          let groupKeyB64: string | undefined;

          if (freshConv.group?.needs_key_rotation || epoch === 0) {
            const rotated = await get().rotateGroupKey(conversationId);
            epoch = rotated.epoch;
            groupKeyB64 = rotated.groupKeyB64;
          } else {
            const keys = await get().ensureGroupKeys(conversationId, epoch);
            groupKeyB64 = keys[epoch];
            if (!groupKeyB64) {
              // Member might lack envelope for current epoch (e.g., reset keys); trigger rotation
              const rotated = await get().rotateGroupKey(conversationId);
              epoch = rotated.epoch;
              groupKeyB64 = rotated.groupKeyB64;
            }
          }

          const clientMsgId = generateUuid();
          const encrypted = await cryptoService.encryptGroupMessage({
            groupKeyB64,
            groupId: conversationId,
            epoch,
            senderId: myIdentity.user_id,
            clientMsgId,
            body: validation.trimmed,
          });

          try {
            const res = await apiClient.sendMessage(conversationId, {
              client_msg_id: clientMsgId,
              msg_type: 'text',
              key_epoch: epoch,
              key_meta: null,
              ciphertext_b64: encrypted.ciphertext_b64,
              nonce_b64: encrypted.nonce_b64,
              msg_salt_b64: encrypted.msg_salt_b64,
            });
            sentDto = res.message;
            break;
          } catch (err: unknown) {
            if (
              isApiError(err) &&
              err.code === 'GROUP_KEY_ROTATION_REQUIRED' &&
              attempt === 0
            ) {
              toast.info('检测到群成员变动，正在自动轮换群密钥并重发...');
              await get().rotateGroupKey(conversationId);
              continue;
            }
            if (isApiError(err) && err.code === 'GROUP_BANNED') {
              void get().refreshConversations();
            }
            throw err;
          }
        }
      }

      if (!sentDto) return;

      await localStorageService.saveCachedMessage({
        message_id: sentDto.id,
        conversation_id: conversationId,
        seq: sentDto.seq,
        body: validation.trimmed,
        recalled: false,
        saved_at_ms: Date.now(),
      });

      const decryptedMsg: DecryptedMessage = {
        id: sentDto.id,
        conversation_id: sentDto.conversation_id,
        seq: sentDto.seq,
        client_msg_id: sentDto.client_msg_id,
        sender_id: sentDto.sender_id,
        msg_type: sentDto.msg_type,
        key_epoch: sentDto.key_epoch,
        key_meta: sentDto.key_meta,
        status: sentDto.status,
        created_at_ms: sentDto.created_at_ms,
        recalled_at_ms: sentDto.recalled_at_ms,
        plaintext: validation.trimmed,
        decryptError: null,
      };

      set((state) => {
        const nextList = mergeMessages(state.messagesByConv[conversationId] ?? [], [
          decryptedMsg,
        ]);
        const nextConvs = sortConversations(
          state.conversations.map((c) => {
            if (c.id !== conversationId) return c;
            const nextLastSeq = Math.max(c.last_seq, sentDto.seq);
            const nextMyRead = Math.max(c.my_last_read_seq, sentDto.seq);
            return {
              ...c,
              last_seq: nextLastSeq,
              my_last_read_seq: nextMyRead,
              unread_count: Math.max(0, nextLastSeq - nextMyRead),
              updated_at_ms: Math.max(c.updated_at_ms, sentDto.created_at_ms),
              last_message: sentDto,
              members_read_state: updateReadStateArray(
                c.members_read_state,
                sentDto.sender_id,
                sentDto.seq,
                sentDto.created_at_ms
              ),
            };
          })
        );
        return {
          messagesByConv: {
            ...state.messagesByConv,
            [conversationId]: nextList,
          },
          conversations: nextConvs,
          conversationPreviews: {
            ...state.conversationPreviews,
            [conversationId]: buildPreviewFromMessage(decryptedMsg),
          },
        };
      });
      sound.playSend();
    },

    recallMessage: async (conversationId, messageId) => {
      const res = await apiClient.recallMessage(conversationId, messageId);
      await localStorageService.eraseRecalledMessage(messageId);
      await applyControlEvent(
        'message.recalled',
        {
          conversation_id: res.conversation_id,
          message_id: res.message_id,
          seq: res.seq,
          recalled_at_ms: res.recalled_at_ms,
        },
        conversationId
      );
      sound.playRecall();
      toast.info('消息已撤回，服务端密文与本地缓存已同步清除');
    },

    reportRead: (conversationId, seq) => {
      if (seq <= 0) return;
      const conv = get().conversations.find((c) => c.id === conversationId);
      if (!conv) return;
      if (seq <= conv.my_last_read_seq) return;

      const prevPending = pendingReadSeqs.get(conversationId) ?? 0;
      if (seq <= prevPending) return;
      pendingReadSeqs.set(conversationId, seq);

      const existingTimer = readDebounceTimers.get(conversationId);
      if (existingTimer) {
        clearTimeout(existingTimer);
      }

      const timer = setTimeout(() => {
        readDebounceTimers.delete(conversationId);
        const targetSeq = pendingReadSeqs.get(conversationId);
        pendingReadSeqs.delete(conversationId);
        if (!targetSeq) return;

        const myId = useAuthStore.getState().user?.id;
        const nowMs = Date.now();
        set((state) => ({
          conversations: state.conversations.map((c) => {
            if (c.id !== conversationId) return c;
            const nextMyRead = Math.max(c.my_last_read_seq, targetSeq);
            return {
              ...c,
              my_last_read_seq: nextMyRead,
              unread_count: Math.max(0, c.last_seq - nextMyRead),
              members_read_state: myId
                ? updateReadStateArray(c.members_read_state, myId, nextMyRead, nowMs)
                : c.members_read_state,
            };
          }),
        }));

        const sentOverWs = wsClient.sendReadAck(conversationId, targetSeq);
        if (!sentOverWs) {
          void apiClient.markRead(conversationId, targetSeq).catch(() => {
            // Will re-sync after reconnect
          });
        }
      }, 300);

      readDebounceTimers.set(conversationId, timer);
    },

    loadGroupDetail: async (groupId) => {
      const { group } = await apiClient.getGroup(groupId);
      const nextProfiles = { ...get().userProfiles };
      for (const m of group.members) {
        nextProfiles[m.user_id] = {
          username: m.username,
          display_name: m.display_name,
        };
      }
      set((state) => ({
        groupDetails: { ...state.groupDetails, [groupId]: group },
        userProfiles: nextProfiles,
        conversations: state.conversations.map((c) =>
          c.id === groupId && c.group
            ? {
                ...c,
                group: {
                  ...c.group,
                  name: group.name,
                  status: group.status,
                  ban_reason: group.ban_reason,
                  current_key_epoch: group.current_key_epoch,
                  needs_key_rotation: group.needs_key_rotation,
                  member_count: group.members.length,
                },
              }
            : c
        ),
      }));
      return group;
    },

    loadGroupJoinRequests: async (groupId) => {
      const { requests } = await apiClient.listGroupJoinRequests(groupId);
      set((state) => ({
        groupJoinRequests: { ...state.groupJoinRequests, [groupId]: requests },
      }));
      return requests;
    },

    createGroup: async ({ name, description, joinPolicy, memberIds }) => {
      const { group } = await apiClient.createGroup({
        name: name.trim(),
        description: description.trim(),
        join_policy: joinPolicy,
        member_ids: memberIds,
      });

      // Step 2: distribute epoch=1 sealed envelopes for all initial members
      try {
        await get().rotateGroupKey(group.id);
      } catch (err: unknown) {
        toast.warning(
          `群组已创建，但初始密钥分发失败：${formatErrorMessage(err)}。发送首条消息时将自动重试。`
        );
      }

      await get().refreshConversations();
      await get().selectConversation(group.id);
      toast.success(`群组「${group.name}」创建成功，已启用端到端群密钥加密`);
      return group;
    },

    updateGroupInfo: async (groupId, payload) => {
      const { group } = await apiClient.updateGroup(groupId, payload);
      set((state) => ({
        groupDetails: { ...state.groupDetails, [groupId]: group },
        conversations: state.conversations.map((c) =>
          c.id === groupId && c.group
            ? { ...c, group: { ...c.group, name: group.name } }
            : c
        ),
      }));
      toast.success('群组资料已更新');
    },

    joinGroupById: async (groupId, note = '') => {
      const res = await apiClient.joinGroup(groupId.trim(), note.trim());
      if (res.joined) {
        await get().refreshConversations();
        await get().selectConversation(groupId.trim());
        toast.success('已成功加入群组');
      } else {
        toast.success('入群申请已提交，等待群主或管理员审批');
      }
      return { joined: res.joined };
    },

    reviewJoinRequest: async (groupId, reqId, action) => {
      await apiClient.reviewGroupJoinRequest(groupId, reqId, action);
      await Promise.all([
        get().loadGroupJoinRequests(groupId),
        get().loadGroupDetail(groupId),
      ]);
      if (action === 'accept') {
        toast.success('已同意入群申请，正在为新成员轮换群密钥...');
        try {
          await get().rotateGroupKey(groupId);
          toast.success('群密钥已更新至新纪元（历史消息对新成员保持隔离）');
        } catch (err: unknown) {
          toast.warning(
            `新成员已入群，但自动轮换群密钥失败：${formatErrorMessage(err)}`
          );
        }
      } else {
        toast.info('已拒绝该入群申请');
      }
    },

    inviteToGroup: async (groupId, userIds) => {
      const { added_user_ids } = await apiClient.inviteGroupMembers(groupId, userIds);
      await get().loadGroupDetail(groupId);
      if (added_user_ids.length > 0) {
        toast.success(`已邀请 ${added_user_ids.length} 位好友入群，正在轮换群密钥...`);
        try {
          await get().rotateGroupKey(groupId);
        } catch (err: unknown) {
          toast.warning(
            `已加入成员，但自动轮换群密钥失败：${formatErrorMessage(err)}`
          );
        }
      } else {
        toast.info('所选好友均已在群组中');
      }
    },

    updateMemberRole: async (groupId, userId, role) => {
      await apiClient.updateGroupMemberRole(groupId, userId, role);
      await get().loadGroupDetail(groupId);
      toast.success(role === 'admin' ? '已设为管理员' : '已取消管理员身份');
    },

    removeOrLeaveGroup: async (groupId, userId) => {
      const myId = useAuthStore.getState().user?.id;
      await apiClient.removeGroupMember(groupId, userId);
      if (userId === myId) {
        set((state) => {
          const nextDetails = { ...state.groupDetails };
          delete nextDetails[groupId];
          return {
            activeConversationId:
              state.activeConversationId === groupId ? null : state.activeConversationId,
            conversations: state.conversations.filter((c) => c.id !== groupId),
            groupDetails: nextDetails,
          };
        });
        toast.info('已退出群组');
      } else {
        await get().loadGroupDetail(groupId);
        toast.success('已移出成员，正在轮换群密钥以确保离群前向保密...');
        try {
          await get().rotateGroupKey(groupId);
        } catch (err: unknown) {
          toast.warning(`成员已移出，下次发消息时将自动轮换密钥：${formatErrorMessage(err)}`);
        }
      }
    },

    transferOwner: async (groupId, newOwnerId) => {
      await apiClient.transferGroupOwner(groupId, newOwnerId);
      await Promise.all([
        get().loadGroupDetail(groupId),
        get().refreshConversations(),
      ]);
      toast.success('群主身份已成功转让');
    },

    disbandGroup: async (groupId) => {
      await apiClient.disbandGroup(groupId);
      set((state) => {
        const nextDetails = { ...state.groupDetails };
        delete nextDetails[groupId];
        return {
          activeConversationId:
            state.activeConversationId === groupId ? null : state.activeConversationId,
          conversations: state.conversations.filter((c) => c.id !== groupId),
          groupDetails: nextDetails,
        };
      });
      toast.info('群组已解散');
    },

    sendFriendRequest: async (toUserId, note = '') => {
      await apiClient.sendFriendRequest(toUserId, note);
      await Promise.all([
        get().refreshFriendsAndRequests(),
        get().refreshConversations(),
      ]);
      toast.success('好友申请已发送');
    },

    respondFriendRequest: async (requestId, action) => {
      const res = await apiClient.respondFriendRequest(requestId, action);
      await Promise.all([
        get().refreshFriendsAndRequests(),
        get().refreshConversations(),
      ]);
      if (action === 'accept') {
        toast.success('已同意好友申请，单聊会话已就绪');
      } else if (action === 'reject') {
        toast.info('已拒绝好友申请');
      } else {
        toast.info('已撤销好友申请');
      }
      return res.conversation_id;
    },

    removeFriend: async (friendId) => {
      await apiClient.removeFriend(friendId);
      await Promise.all([
        get().refreshFriendsAndRequests(),
        get().refreshConversations(),
      ]);
      toast.info('已解除好友关系（历史记录保留只读）');
    },

    updateFriendRemark: async (friendId, remark) => {
      const res = await apiClient.setFriendRemark(friendId, remark);
      const nextRemark = res.remark ?? '';
      set((state) => ({
        friends: state.friends.map((f) =>
          f.user_id === friendId ? { ...f, remark: nextRemark } : f
        ),
        conversations: state.conversations.map((c) =>
          c.type === 'direct' && c.peer?.user_id === friendId
            ? { ...c, peer: { ...c.peer, remark: nextRemark } }
            : c
        ),
      }));
      toast.success(nextRemark ? '好友备注已更新' : '已清除好友备注');
    },

    handleWsFrame: async (frame: WsFrame) => {
      const payload = asRecord(frame.payload);
      const myId = useAuthStore.getState().user?.id;

      switch (frame.type) {
        case 'message.new': {
          const rawMsg = payload.message as MessageDTO | undefined;
          if (!rawMsg || typeof rawMsg.id !== 'string') return;

          let conv = get().conversations.find((c) => c.id === rawMsg.conversation_id);
          if (!conv) {
            await get().refreshConversations();
            conv = get().conversations.find((c) => c.id === rawMsg.conversation_id);
          }
          if (!conv) return;

          const decrypted = await decryptSingleMessage(conv, rawMsg);
          const isActive = get().activeConversationId === conv.id;
          const isFromMe = rawMsg.sender_id === myId;

          set((state) => {
            const existingLoaded = state.messagesByConv[conv.id];
            const nextMsgsByConv = existingLoaded
              ? {
                  ...state.messagesByConv,
                  [conv.id]: mergeMessages(existingLoaded, [decrypted]),
                }
              : isActive
                ? { ...state.messagesByConv, [conv.id]: [decrypted] }
                : state.messagesByConv;

            const nextConvs = sortConversations(
              state.conversations.map((c) => {
                if (c.id !== conv.id) return c;
                const nextLastSeq = Math.max(c.last_seq, rawMsg.seq);
                const nextMyRead =
                  isFromMe || isActive
                    ? Math.max(c.my_last_read_seq, rawMsg.seq)
                    : c.my_last_read_seq;
                return {
                  ...c,
                  last_seq: nextLastSeq,
                  my_last_read_seq: nextMyRead,
                  unread_count: Math.max(0, nextLastSeq - nextMyRead),
                  updated_at_ms: Math.max(c.updated_at_ms, rawMsg.created_at_ms),
                  last_message: rawMsg,
                  members_read_state: updateReadStateArray(
                    c.members_read_state,
                    rawMsg.sender_id,
                    rawMsg.seq,
                    rawMsg.created_at_ms
                  ),
                };
              })
            );

            return {
              messagesByConv: nextMsgsByConv,
              conversations: nextConvs,
              conversationPreviews: {
                ...state.conversationPreviews,
                [conv.id]: buildPreviewFromMessage(decrypted),
              },
            };
          });

          if (!isFromMe) {
            sound.playReceive();
            if (isActive) {
              get().reportRead(conv.id, rawMsg.seq);
            }
            const isHidden = typeof document !== 'undefined' && document.hidden;
            if (!isActive || isHidden) {
              const convTitle =
                conv.type === 'group'
                  ? conv.group?.name || '群聊消息'
                  : conv.peer?.remark ||
                    conv.peer?.display_name ||
                    conv.peer?.username ||
                    '新消息';
              const bodyText =
                decrypted.plaintext ??
                (decrypted.status === 'recalled' ? '对方撤回了一条消息' : '收到一条加密消息');
              void notifications.notify(convTitle, bodyText, conv.id);
            }
          }
          break;
        }

        case 'friend.request': {
          await get().refreshFriendsAndRequests();
          sound.playNotify();
          toast.info('收到一条新的好友申请');
          if (typeof document !== 'undefined' && document.hidden) {
            void notifications.notify('新的好友申请', '有人请求添加您为好友', 'friend_request');
          }
          break;
        }

        case 'friend.accepted': {
          await Promise.all([
            get().refreshFriendsAndRequests(),
            get().refreshConversations(),
          ]);
          sound.playNotify();
          toast.success('好友申请已通过，现在可以开始端到端加密聊天');
          if (typeof document !== 'undefined' && document.hidden) {
            void notifications.notify('好友申请已通过', '现在可以开始端到端加密聊天', 'friend_accepted');
          }
          break;
        }

        case 'friend.removed': {
          const convId = readString(payload, 'conversation_id');
          if (convId) {
            set((state) => ({
              conversations: state.conversations.map((c) =>
                c.id === convId && c.peer
                  ? { ...c, peer: { ...c.peer, is_friend: false } }
                  : c
              ),
            }));
          }
          await get().refreshFriendsAndRequests();
          toast.info('对方已解除好友关系');
          break;
        }

        default: {
          const eventId = readNumber(payload, 'event_id');
          await applyControlEvent(frame.type, payload, undefined, eventId);
          break;
        }
      }
    },

    syncAfterReconnect: async () => {
      const user = useAuthStore.getState().user;
      if (!user) return;

      let cursor = get().latestEventId;
      let pages = 0;

      try {
        while (pages < 20) {
          pages += 1;
          const res = await apiClient.syncEvents(cursor, 200);
          for (const ev of res.events as SyncEventDTO[]) {
            await applyControlEvent(
              ev.event_type,
              asRecord(ev.payload),
              ev.conversation_id,
              ev.event_id
            );
          }
          if (res.latest_event_id > cursor) {
            cursor = res.latest_event_id;
            await advanceCursor(cursor);
          }
          if (!res.has_more || res.events.length === 0) {
            break;
          }
        }

        await Promise.all([
          get().refreshConversations(),
          get().refreshFriendsAndRequests(),
        ]);

        // Catch up any missed messages in the active conversation
        const activeId = get().activeConversationId;
        if (activeId) {
          const conv = get().conversations.find((c) => c.id === activeId);
          const loaded = get().messagesByConv[activeId] ?? [];
          if (conv && loaded.length > 0) {
            const maxSeq = loaded[loaded.length - 1].seq;
            if (conv.last_seq > maxSeq) {
              const { messages } = await apiClient.listMessages(activeId, {
                after_seq: maxSeq,
                limit: 100,
              });
              const decrypted = await Promise.all(
                messages.map((m) => decryptSingleMessage(conv, m))
              );
              if (decrypted.length > 0) {
                set((state) => ({
                  messagesByConv: {
                    ...state.messagesByConv,
                    [activeId]: mergeMessages(
                      state.messagesByConv[activeId] ?? [],
                      decrypted
                    ),
                  },
                }));
                const newMax = decrypted[decrypted.length - 1].seq;
                get().reportRead(activeId, newMax);
              }
            }
          }
        }
      } catch {
        // Silent retry on next reconnect
      }
    },
  };
});
