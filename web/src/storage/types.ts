import type { KeyBundleDTO } from '../api/types';
import type { LocalIdentityKeys } from '../crypto/types';

export interface CachedGroupKey {
  group_id: string;
  key_epoch: number;
  group_key_b64: string;
  saved_at_ms: number;
}

export interface CachedPlaintextMessage {
  message_id: string;
  conversation_id: string;
  seq: number;
  body: string;
  recalled: boolean;
  saved_at_ms: number;
}

export interface LocalStorageService {
  getIdentity(userId: string): Promise<LocalIdentityKeys | null>;
  saveIdentity(identity: LocalIdentityKeys): Promise<void>;
  deleteIdentity(userId: string): Promise<void>;

  getKeyBundle(userId: string): Promise<KeyBundleDTO | null>;
  saveKeyBundles(bundles: KeyBundleDTO[]): Promise<void>;

  getGroupKey(groupId: string, epoch: number): Promise<string | null>;
  getAllGroupKeys(groupId: string): Promise<Record<number, string>>;
  saveGroupKey(groupId: string, epoch: number, groupKeyB64: string): Promise<void>;

  getCachedMessage(messageId: string): Promise<CachedPlaintextMessage | null>;
  saveCachedMessage(entry: CachedPlaintextMessage): Promise<void>;
  eraseRecalledMessage(messageId: string): Promise<void>;

  getSyncCursor(userId: string): Promise<number>;
  setSyncCursor(userId: string, eventId: number): Promise<void>;

  clearUserSessionData(userId: string): Promise<void>;
}
