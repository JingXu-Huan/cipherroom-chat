import type { KeyBundleDTO } from '../api/types';
import type { LocalIdentityKeys } from '../crypto/types';
import type {
  CachedGroupKey,
  CachedPlaintextMessage,
  LocalStorageService,
} from './types';

export const DEFAULT_DB_NAME = 'e2ee_chat_local_v1';
const DB_VERSION = 1;

const STORE_IDENTITIES = 'identities';
const STORE_KEY_BUNDLES = 'key_bundles';
const STORE_GROUP_KEYS = 'group_keys';
const STORE_CACHED_MESSAGES = 'cached_messages';
const STORE_SYNC_CURSORS = 'sync_cursors';

const INDEX_GROUP_KEYS_BY_GROUP_ID = 'by_group_id';
const INDEX_CACHED_MESSAGES_BY_CONV_ID = 'by_conversation_id';

interface SyncCursorRecord {
  user_id: string;
  event_id: number;
  updated_at_ms: number;
}

function requestToPromise<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () =>
      reject(request.error ?? new Error('IndexedDB request failed'));
  });
}

function transactionDone(tx: IDBTransaction): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error('IndexedDB transaction failed'));
    tx.onabort = () => reject(tx.error ?? new Error('IndexedDB transaction aborted'));
  });
}

function initSchema(db: IDBDatabase): void {
  if (!db.objectStoreNames.contains(STORE_IDENTITIES)) {
    db.createObjectStore(STORE_IDENTITIES, { keyPath: 'user_id' });
  }
  if (!db.objectStoreNames.contains(STORE_KEY_BUNDLES)) {
    db.createObjectStore(STORE_KEY_BUNDLES, { keyPath: 'user_id' });
  }
  if (!db.objectStoreNames.contains(STORE_GROUP_KEYS)) {
    const groupKeyStore = db.createObjectStore(STORE_GROUP_KEYS, {
      keyPath: ['group_id', 'key_epoch'],
    });
    groupKeyStore.createIndex(INDEX_GROUP_KEYS_BY_GROUP_ID, 'group_id', {
      unique: false,
    });
  }
  if (!db.objectStoreNames.contains(STORE_CACHED_MESSAGES)) {
    const messageStore = db.createObjectStore(STORE_CACHED_MESSAGES, {
      keyPath: 'message_id',
    });
    messageStore.createIndex(INDEX_CACHED_MESSAGES_BY_CONV_ID, 'conversation_id', {
      unique: false,
    });
  }
  if (!db.objectStoreNames.contains(STORE_SYNC_CURSORS)) {
    db.createObjectStore(STORE_SYNC_CURSORS, { keyPath: 'user_id' });
  }
}

export function createLocalStorageService(
  dbName: string = DEFAULT_DB_NAME
): LocalStorageService {
  let dbPromise: Promise<IDBDatabase> | null = null;

  function openDb(): Promise<IDBDatabase> {
    if (dbPromise) {
      return dbPromise;
    }

    dbPromise = new Promise<IDBDatabase>((resolve, reject) => {
      const idb = globalThis.indexedDB;
      if (!idb) {
        dbPromise = null;
        reject(new Error('IndexedDB is not available in this environment'));
        return;
      }

      const request = idb.open(dbName, DB_VERSION);

      request.onupgradeneeded = () => {
        initSchema(request.result);
      };

      request.onsuccess = () => {
        const db = request.result;
        db.onversionchange = () => {
          db.close();
          dbPromise = null;
        };
        db.onclose = () => {
          dbPromise = null;
        };
        resolve(db);
      };

      request.onerror = () => {
        dbPromise = null;
        reject(request.error ?? new Error('Failed to open IndexedDB database'));
      };

      request.onblocked = () => {
        dbPromise = null;
        reject(new Error('IndexedDB open request was blocked'));
      };
    });

    return dbPromise;
  }

  return {
    async getIdentity(userId: string): Promise<LocalIdentityKeys | null> {
      const db = await openDb();
      const tx = db.transaction(STORE_IDENTITIES, 'readonly');
      const result = await requestToPromise<LocalIdentityKeys | undefined>(
        tx.objectStore(STORE_IDENTITIES).get(userId)
      );
      return result ?? null;
    },

    async saveIdentity(identity: LocalIdentityKeys): Promise<void> {
      const db = await openDb();
      const tx = db.transaction(STORE_IDENTITIES, 'readwrite');
      tx.objectStore(STORE_IDENTITIES).put({ ...identity });
      await transactionDone(tx);
    },

    async deleteIdentity(userId: string): Promise<void> {
      const db = await openDb();
      const tx = db.transaction(STORE_IDENTITIES, 'readwrite');
      tx.objectStore(STORE_IDENTITIES).delete(userId);
      await transactionDone(tx);
    },

    async getKeyBundle(userId: string): Promise<KeyBundleDTO | null> {
      const db = await openDb();
      const tx = db.transaction(STORE_KEY_BUNDLES, 'readonly');
      const result = await requestToPromise<KeyBundleDTO | undefined>(
        tx.objectStore(STORE_KEY_BUNDLES).get(userId)
      );
      return result ?? null;
    },

    async saveKeyBundles(bundles: KeyBundleDTO[]): Promise<void> {
      if (bundles.length === 0) {
        return;
      }
      const db = await openDb();
      const tx = db.transaction(STORE_KEY_BUNDLES, 'readwrite');
      const store = tx.objectStore(STORE_KEY_BUNDLES);
      for (const bundle of bundles) {
        store.put({ ...bundle });
      }
      await transactionDone(tx);
    },

    async getGroupKey(groupId: string, epoch: number): Promise<string | null> {
      const db = await openDb();
      const tx = db.transaction(STORE_GROUP_KEYS, 'readonly');
      const result = await requestToPromise<CachedGroupKey | undefined>(
        tx.objectStore(STORE_GROUP_KEYS).get([groupId, epoch])
      );
      return result ? result.group_key_b64 : null;
    },

    async getAllGroupKeys(groupId: string): Promise<Record<number, string>> {
      const db = await openDb();
      const tx = db.transaction(STORE_GROUP_KEYS, 'readonly');
      const index = tx.objectStore(STORE_GROUP_KEYS).index(INDEX_GROUP_KEYS_BY_GROUP_ID);
      const records = await requestToPromise<CachedGroupKey[]>(
        index.getAll(IDBKeyRange.only(groupId))
      );
      const map: Record<number, string> = {};
      for (const rec of records) {
        map[rec.key_epoch] = rec.group_key_b64;
      }
      return map;
    },

    async saveGroupKey(
      groupId: string,
      epoch: number,
      groupKeyB64: string
    ): Promise<void> {
      const db = await openDb();
      const tx = db.transaction(STORE_GROUP_KEYS, 'readwrite');
      const record: CachedGroupKey = {
        group_id: groupId,
        key_epoch: epoch,
        group_key_b64: groupKeyB64,
        saved_at_ms: Date.now(),
      };
      tx.objectStore(STORE_GROUP_KEYS).put(record);
      await transactionDone(tx);
    },

    async getCachedMessage(messageId: string): Promise<CachedPlaintextMessage | null> {
      const db = await openDb();
      const tx = db.transaction(STORE_CACHED_MESSAGES, 'readonly');
      const result = await requestToPromise<CachedPlaintextMessage | undefined>(
        tx.objectStore(STORE_CACHED_MESSAGES).get(messageId)
      );
      return result ?? null;
    },

    async saveCachedMessage(entry: CachedPlaintextMessage): Promise<void> {
      const db = await openDb();
      const tx = db.transaction(STORE_CACHED_MESSAGES, 'readwrite');
      const store = tx.objectStore(STORE_CACHED_MESSAGES);
      const existing = await requestToPromise<CachedPlaintextMessage | undefined>(
        store.get(entry.message_id)
      );
      const isRecalled = Boolean(existing?.recalled || entry.recalled);
      const record: CachedPlaintextMessage = {
        message_id: entry.message_id,
        conversation_id: entry.conversation_id || existing?.conversation_id || '',
        seq: entry.seq || existing?.seq || 0,
        body: isRecalled ? '' : entry.body,
        recalled: isRecalled,
        saved_at_ms: entry.saved_at_ms,
      };
      store.put(record);
      await transactionDone(tx);
    },

    async eraseRecalledMessage(messageId: string): Promise<void> {
      const db = await openDb();
      const tx = db.transaction(STORE_CACHED_MESSAGES, 'readwrite');
      const store = tx.objectStore(STORE_CACHED_MESSAGES);
      const existing = await requestToPromise<CachedPlaintextMessage | undefined>(
        store.get(messageId)
      );
      const scrubbed: CachedPlaintextMessage = {
        message_id: messageId,
        conversation_id: existing?.conversation_id ?? '',
        seq: existing?.seq ?? 0,
        body: '',
        recalled: true,
        saved_at_ms: Date.now(),
      };
      store.put(scrubbed);
      await transactionDone(tx);
    },

    async getSyncCursor(userId: string): Promise<number> {
      const db = await openDb();
      const tx = db.transaction(STORE_SYNC_CURSORS, 'readonly');
      const result = await requestToPromise<SyncCursorRecord | undefined>(
        tx.objectStore(STORE_SYNC_CURSORS).get(userId)
      );
      return result ? result.event_id : 0;
    },

    async setSyncCursor(userId: string, eventId: number): Promise<void> {
      const db = await openDb();
      const tx = db.transaction(STORE_SYNC_CURSORS, 'readwrite');
      const record: SyncCursorRecord = {
        user_id: userId,
        event_id: Math.max(0, Math.floor(eventId)),
        updated_at_ms: Date.now(),
      };
      tx.objectStore(STORE_SYNC_CURSORS).put(record);
      await transactionDone(tx);
    },

    async clearUserSessionData(userId: string): Promise<void> {
      const db = await openDb();
      const tx = db.transaction(
        [
          STORE_IDENTITIES,
          STORE_CACHED_MESSAGES,
          STORE_GROUP_KEYS,
          STORE_KEY_BUNDLES,
          STORE_SYNC_CURSORS,
        ],
        'readwrite'
      );
      tx.objectStore(STORE_IDENTITIES).delete(userId);
      tx.objectStore(STORE_CACHED_MESSAGES).clear();
      tx.objectStore(STORE_GROUP_KEYS).clear();
      tx.objectStore(STORE_KEY_BUNDLES).clear();
      tx.objectStore(STORE_SYNC_CURSORS).delete(userId);
      await transactionDone(tx);
    },
  };
}
