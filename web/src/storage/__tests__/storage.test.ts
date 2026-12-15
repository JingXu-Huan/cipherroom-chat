import 'fake-indexeddb/auto';
import { beforeEach, describe, expect, it } from 'vitest';
import type { KeyBundleDTO } from '../../api/types';
import type { LocalIdentityKeys } from '../../crypto/types';
import {
  createLocalStorageService,
  type CachedPlaintextMessage,
  type LocalStorageService,
} from '../index';

let dbSeq = 0;

function makeIdentity(userId: string, keyVersion = 1): LocalIdentityKeys {
  return {
    user_id: userId,
    key_version: keyVersion,
    ik_sign_priv_b64: `sign-priv-${userId}-${keyVersion}`,
    ik_sign_pub_b64: `sign-pub-${userId}-${keyVersion}`,
    ik_dh_priv_b64: `dh-priv-${userId}-${keyVersion}`,
    ik_dh_pub_b64: `dh-pub-${userId}-${keyVersion}`,
    dh_pub_signature_b64: `sig-${userId}-${keyVersion}`,
    created_at_ms: 1765690000000,
  };
}

function makeBundle(userId: string): KeyBundleDTO {
  return {
    user_id: userId,
    username: `user_${userId}`,
    display_name: `User ${userId}`,
    identity_sign_pub_b64: `sign-pub-${userId}`,
    identity_dh_pub_b64: `dh-pub-${userId}`,
    dh_pub_signature_b64: `sig-${userId}`,
    key_version: 1,
  };
}

describe('IndexedDB LocalStorageService', () => {
  let storage: LocalStorageService;

  beforeEach(() => {
    dbSeq += 1;
    storage = createLocalStorageService(`test_chat_db_${Date.now()}_${dbSeq}`);
  });

  it('reads, writes, updates, and deletes identity keys without touching localStorage/sessionStorage', async () => {
    const localBefore = globalThis.localStorage?.length ?? 0;
    const sessionBefore = globalThis.sessionStorage?.length ?? 0;

    expect(await storage.getIdentity('u-alice')).toBeNull();

    const id1 = makeIdentity('u-alice', 1);
    await storage.saveIdentity(id1);
    expect(await storage.getIdentity('u-alice')).toEqual(id1);

    const id2 = makeIdentity('u-alice', 2);
    await storage.saveIdentity(id2);
    expect(await storage.getIdentity('u-alice')).toEqual(id2);

    await storage.deleteIdentity('u-alice');
    expect(await storage.getIdentity('u-alice')).toBeNull();

    expect(globalThis.localStorage?.length ?? 0).toBe(localBefore);
    expect(globalThis.sessionStorage?.length ?? 0).toBe(sessionBefore);
  });

  it('saves and retrieves peer key bundles in batch', async () => {
    expect(await storage.getKeyBundle('u-bob')).toBeNull();

    const bob = makeBundle('u-bob');
    const carol = makeBundle('u-carol');
    await storage.saveKeyBundles([bob, carol]);

    expect(await storage.getKeyBundle('u-bob')).toEqual(bob);
    expect(await storage.getKeyBundle('u-carol')).toEqual(carol);
    expect(await storage.getKeyBundle('u-unknown')).toBeNull();
  });

  it('stores and retrieves group keys by groupId and epoch', async () => {
    expect(await storage.getGroupKey('grp-1', 1)).toBeNull();
    expect(await storage.getAllGroupKeys('grp-1')).toEqual({});

    await storage.saveGroupKey('grp-1', 1, 'gk-1-e1');
    await storage.saveGroupKey('grp-1', 2, 'gk-1-e2');
    await storage.saveGroupKey('grp-2', 1, 'gk-2-e1');

    expect(await storage.getGroupKey('grp-1', 1)).toBe('gk-1-e1');
    expect(await storage.getGroupKey('grp-1', 2)).toBe('gk-1-e2');
    expect(await storage.getGroupKey('grp-1', 3)).toBeNull();
    expect(await storage.getAllGroupKeys('grp-1')).toEqual({
      1: 'gk-1-e1',
      2: 'gk-1-e2',
    });
    expect(await storage.getAllGroupKeys('grp-2')).toEqual({
      1: 'gk-2-e1',
    });
  });

  it('caches plaintext messages and completely erases plaintext when recalled', async () => {
    const entry: CachedPlaintextMessage = {
      message_id: 'msg-100',
      conversation_id: 'conv-1',
      seq: 12,
      body: '机密消息内容 🔐',
      recalled: false,
      saved_at_ms: 1765690001000,
    };

    await storage.saveCachedMessage(entry);
    expect(await storage.getCachedMessage('msg-100')).toEqual(entry);

    await storage.eraseRecalledMessage('msg-100');
    const afterRecall = await storage.getCachedMessage('msg-100');
    expect(afterRecall).not.toBeNull();
    expect(afterRecall?.recalled).toBe(true);
    expect(afterRecall?.body).toBe('');
    expect(afterRecall?.conversation_id).toBe('conv-1');
    expect(afterRecall?.seq).toBe(12);

    // Out-of-order save after recall must NOT resurrect original plaintext
    await storage.saveCachedMessage(entry);
    const afterStaleSave = await storage.getCachedMessage('msg-100');
    expect(afterStaleSave?.recalled).toBe(true);
    expect(afterStaleSave?.body).toBe('');

    // Recalling an uncached message also stores a safe empty recalled tombstone
    await storage.eraseRecalledMessage('msg-unseen');
    const unseen = await storage.getCachedMessage('msg-unseen');
    expect(unseen?.recalled).toBe(true);
    expect(unseen?.body).toBe('');
  });

  it('reads and updates per-user sync cursors', async () => {
    expect(await storage.getSyncCursor('u-alice')).toBe(0);

    await storage.setSyncCursor('u-alice', 42);
    await storage.setSyncCursor('u-bob', 99);

    expect(await storage.getSyncCursor('u-alice')).toBe(42);
    expect(await storage.getSyncCursor('u-bob')).toBe(99);

    await storage.setSyncCursor('u-alice', 120);
    expect(await storage.getSyncCursor('u-alice')).toBe(120);
  });

  it('clears user session data (identity, messages, group keys, bundles, sync cursor) without removing other users', async () => {
    const aliceId = makeIdentity('u-alice', 1);
    const bobId = makeIdentity('u-bob', 1);
    await storage.saveIdentity(aliceId);
    await storage.saveIdentity(bobId);
    await storage.saveKeyBundles([makeBundle('u-bob')]);
    await storage.saveGroupKey('grp-1', 1, 'gk-1-e1');
    await storage.saveCachedMessage({
      message_id: 'msg-1',
      conversation_id: 'conv-1',
      seq: 1,
      body: 'plaintext to clear',
      recalled: false,
      saved_at_ms: 1765690000000,
    });
    await storage.setSyncCursor('u-alice', 77);
    await storage.setSyncCursor('u-bob', 88);

    await storage.clearUserSessionData('u-alice');

    expect(await storage.getIdentity('u-alice')).toBeNull();
    expect(await storage.getCachedMessage('msg-1')).toBeNull();
    expect(await storage.getGroupKey('grp-1', 1)).toBeNull();
    expect(await storage.getKeyBundle('u-bob')).toBeNull();
    expect(await storage.getSyncCursor('u-alice')).toBe(0);
    // Other user's identity and sync cursor remain isolated
    expect(await storage.getIdentity('u-bob')).toEqual(bobId);
    expect(await storage.getSyncCursor('u-bob')).toBe(88);
  });
});
