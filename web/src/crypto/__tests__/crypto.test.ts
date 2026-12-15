import { sha256 } from '@noble/hashes/sha2';
import { beforeAll, describe, expect, it } from 'vitest';
import type { GroupKeyEnvelopeDTO, KeyBundleDTO } from '../../api/types';
import {
  MAX_MESSAGE_CODEPOINTS,
  coreCryptoService,
  countUnicodeCodePoints,
  cryptoService,
  validateMessageBody,
  type BootstrapCryptoBundle,
  type LocalIdentityKeys,
} from '../index';
import { hasLeadingZeroBits } from '../core';
import { fromBase64, toBase64, utf8ToBytes } from '../encoding';
import { dispatchCryptoRequest } from '../worker';

function identityToBundle(
  identity: LocalIdentityKeys,
  username: string,
  displayName: string
): KeyBundleDTO {
  return {
    user_id: identity.user_id,
    username,
    display_name: displayName,
    identity_sign_pub_b64: identity.ik_sign_pub_b64,
    identity_dh_pub_b64: identity.ik_dh_pub_b64,
    dh_pub_signature_b64: identity.dh_pub_signature_b64,
    key_version: identity.key_version,
  };
}

function flipFirstByteB64(b64: string): string {
  const bytes = fromBase64(b64);
  bytes[0] ^= 0xff;
  return toBase64(bytes);
}

describe('encoding & message validation', () => {
  it('encodes and decodes Base64 across edge lengths and large buffers without stack overflow', () => {
    for (const len of [0, 1, 2, 3, 4, 15, 16, 31, 32, 64, 100_000]) {
      const data = new Uint8Array(len);
      for (let i = 0; i < len; i++) {
        data[i] = (i * 131 + 17) & 0xff;
      }
      const b64 = toBase64(data);
      const decoded = fromBase64(b64);
      expect(decoded).toEqual(data);
    }
    expect(() => fromBase64('abc')).toThrow();
    expect(() => fromBase64('ab$d')).toThrow();
  });

  it('validates message bodies and counts Unicode code points accurately for Emoji', () => {
    const emptyRes = validateMessageBody('');
    expect(emptyRes.ok).toBe(false);
    expect(emptyRes.valid).toBe(false);
    expect(validateMessageBody('   \t\n\r  ').ok).toBe(false);

    const simple = validateMessageBody('  Hello 你好 🚀👍🏽  ');
    expect(simple.ok).toBe(true);
    expect(simple.valid).toBe(true);
    expect(simple.trimmed).toBe('Hello 你好 🚀👍🏽');
    expect(simple.codePoints).toBe(countUnicodeCodePoints('Hello 你好 🚀👍🏽'));

    // Each '🚀' is 2 UTF-16 code units, 1 Unicode code point
    const exact4000Emoji = '🚀'.repeat(MAX_MESSAGE_CODEPOINTS);
    expect(exact4000Emoji.length).toBe(MAX_MESSAGE_CODEPOINTS * 2);
    const exactResult = validateMessageBody(exact4000Emoji);
    expect(exactResult.ok).toBe(true);
    expect(exactResult.valid).toBe(true);
    expect(exactResult.codePoints).toBe(MAX_MESSAGE_CODEPOINTS);

    const overLimitEmoji = '🚀'.repeat(MAX_MESSAGE_CODEPOINTS + 1);
    const overResult = validateMessageBody(overLimitEmoji);
    expect(overResult.ok).toBe(false);
    expect(overResult.valid).toBe(false);
    expect(overResult.codePoints).toBe(MAX_MESSAGE_CODEPOINTS + 1);
  });

  it('dispatches worker RPC requests cleanly via dispatchCryptoRequest', async () => {
    const nonce = await dispatchCryptoRequest({
      id: 1,
      method: 'solvePow',
      args: ['worker-seed', 8],
    });
    expect(typeof nonce).toBe('string');
    const digest = sha256(utf8ToBytes(`worker-seed:${nonce as string}`));
    expect(hasLeadingZeroBits(digest, 8)).toBe(true);
  });
});

describe('auth verifier, PoW, and recovery code', () => {
  it('derives deterministic auth verifier and isolates different salts/passwords', async () => {
    const salt1 = coreCryptoService.generateAuthSaltB64();
    const salt2 = coreCryptoService.generateAuthSaltB64();
    expect(fromBase64(salt1).byteLength).toBe(16);
    expect(salt1).not.toBe(salt2);

    const v1a = await coreCryptoService.deriveAuthVerifier('MyStrongPass123!', salt1);
    const v1b = await coreCryptoService.deriveAuthVerifier('MyStrongPass123!', salt1);
    const v2 = await coreCryptoService.deriveAuthVerifier('MyStrongPass123!', salt2);
    const v3 = await coreCryptoService.deriveAuthVerifier('DifferentPass123!', salt1);

    expect(fromBase64(v1a).byteLength).toBe(32);
    expect(v1a).toBe(v1b);
    expect(v1a).not.toBe(v2);
    expect(v1a).not.toBe(v3);

    await expect(
      coreCryptoService.deriveAuthVerifier('pw', toBase64(new Uint8Array(8)))
    ).rejects.toThrow();
  }, 30_000);

  it('solves PoW with exact leading zero bits and handles difficulty <= 0', async () => {
    expect(await coreCryptoService.solvePow('seed-zero', 0)).toBe('0');
    expect(await coreCryptoService.solvePow('seed-neg', -4)).toBe('0');

    for (const difficulty of [8, 12]) {
      const seed = `challenge-seed-${difficulty}`;
      const nonce = await coreCryptoService.solvePow(seed, difficulty);
      expect(/^\d+$/.test(nonce)).toBe(true);
      const digest = sha256(utf8ToBytes(`${seed}:${nonce}`));
      expect(hasLeadingZeroBits(digest, difficulty)).toBe(true);
    }
  });

  it('generates high-entropy readable recovery codes', () => {
    const c1 = coreCryptoService.generateRecoveryCode();
    const c2 = coreCryptoService.generateRecoveryCode();
    expect(c1).toMatch(/^[A-HJ-NP-Z2-9]{4}(-[A-HJ-NP-Z2-9]{4}){5}$/);
    expect(c2).toMatch(/^[A-HJ-NP-Z2-9]{4}(-[A-HJ-NP-Z2-9]{4}){5}$/);
    expect(c1).not.toBe(c2);
  });
});

describe('identity, backup, safety number, DM E2EE, and Group E2EE', () => {
  const recoveryPassphrase = 'correct-horse-battery-staple-2026';
  let aliceBootstrap: BootstrapCryptoBundle;
  let bobBootstrap: BootstrapCryptoBundle;
  let carolBootstrap: BootstrapCryptoBundle;
  let daveBootstrap: BootstrapCryptoBundle;

  let aliceBundle: KeyBundleDTO;
  let bobBundle: KeyBundleDTO;
  let carolBundle: KeyBundleDTO;

  beforeAll(async () => {
    // Use distinct key versions for Alice (v2) and Bob (v5) to also verify asymmetric key_version handling
    aliceBootstrap = await coreCryptoService.createIdentityAndBackup(
      'user-alice',
      2,
      recoveryPassphrase
    );
    bobBootstrap = await coreCryptoService.createIdentityAndBackup(
      'user-bob',
      5,
      'bob-recovery-code'
    );
    carolBootstrap = await coreCryptoService.createIdentityAndBackup(
      'user-carol',
      1,
      'carol-recovery-code'
    );
    daveBootstrap = await coreCryptoService.createIdentityAndBackup(
      'user-dave',
      1,
      'dave-recovery-code'
    );

    aliceBundle = identityToBundle(aliceBootstrap.identity, 'alice', 'Alice');
    bobBundle = identityToBundle(bobBootstrap.identity, 'bob', 'Bob');
    carolBundle = identityToBundle(carolBootstrap.identity, 'carol', 'Carol');
  }, 60_000);

  it('verifies identity key bundle self-signature and rejects tampered fields', async () => {
    expect(await coreCryptoService.verifyKeyBundle(aliceBundle)).toBe(true);
    expect(await coreCryptoService.verifyKeyBundle(bobBundle)).toBe(true);

    // Tampered DH public key
    expect(
      await coreCryptoService.verifyKeyBundle({
        ...aliceBundle,
        identity_dh_pub_b64: bobBundle.identity_dh_pub_b64,
      })
    ).toBe(false);

    // Tampered signing public key
    expect(
      await coreCryptoService.verifyKeyBundle({
        ...aliceBundle,
        identity_sign_pub_b64: bobBundle.identity_sign_pub_b64,
      })
    ).toBe(false);

    // Tampered user_id
    expect(
      await coreCryptoService.verifyKeyBundle({
        ...aliceBundle,
        user_id: 'user-mallory',
      })
    ).toBe(false);

    // Tampered key_version
    expect(
      await coreCryptoService.verifyKeyBundle({
        ...aliceBundle,
        key_version: aliceBundle.key_version + 1,
      })
    ).toBe(false);

    // Tampered signature
    expect(
      await coreCryptoService.verifyKeyBundle({
        ...aliceBundle,
        dh_pub_signature_b64: flipFirstByteB64(aliceBundle.dh_pub_signature_b64),
      })
    ).toBe(false);
  });

  it('decrypts cloud key backup accurately and rejects wrong passphrase, tampered AAD, or mismatched expected keys', async () => {
    const recovered = await coreCryptoService.decryptKeyBackup({
      userId: aliceBootstrap.identity.user_id,
      keyVersion: aliceBootstrap.identity.key_version,
      recoveryPassphrase,
      encryptedBlobB64: aliceBootstrap.backup.encrypted_blob_b64,
      cipherNonceB64: aliceBootstrap.backup.cipher_nonce_b64,
      kdfSaltB64: aliceBootstrap.backup.kdf_salt_b64,
      kdfParams: aliceBootstrap.backup.kdf_params,
      expectedSignPubB64: aliceBootstrap.identity.ik_sign_pub_b64,
      expectedDhPubB64: aliceBootstrap.identity.ik_dh_pub_b64,
    });

    expect(recovered).toEqual(aliceBootstrap.identity);

    // Wrong recovery passphrase
    await expect(
      coreCryptoService.decryptKeyBackup({
        userId: aliceBootstrap.identity.user_id,
        keyVersion: aliceBootstrap.identity.key_version,
        recoveryPassphrase: 'wrong-passphrase',
        encryptedBlobB64: aliceBootstrap.backup.encrypted_blob_b64,
        cipherNonceB64: aliceBootstrap.backup.cipher_nonce_b64,
        kdfSaltB64: aliceBootstrap.backup.kdf_salt_b64,
        kdfParams: aliceBootstrap.backup.kdf_params,
      })
    ).rejects.toThrow();

    // Modified AAD: wrong userId
    await expect(
      coreCryptoService.decryptKeyBackup({
        userId: 'user-other',
        keyVersion: aliceBootstrap.identity.key_version,
        recoveryPassphrase,
        encryptedBlobB64: aliceBootstrap.backup.encrypted_blob_b64,
        cipherNonceB64: aliceBootstrap.backup.cipher_nonce_b64,
        kdfSaltB64: aliceBootstrap.backup.kdf_salt_b64,
        kdfParams: aliceBootstrap.backup.kdf_params,
      })
    ).rejects.toThrow();

    // Modified AAD: wrong keyVersion
    await expect(
      coreCryptoService.decryptKeyBackup({
        userId: aliceBootstrap.identity.user_id,
        keyVersion: aliceBootstrap.identity.key_version + 1,
        recoveryPassphrase,
        encryptedBlobB64: aliceBootstrap.backup.encrypted_blob_b64,
        cipherNonceB64: aliceBootstrap.backup.cipher_nonce_b64,
        kdfSaltB64: aliceBootstrap.backup.kdf_salt_b64,
        kdfParams: aliceBootstrap.backup.kdf_params,
      })
    ).rejects.toThrow();

    // Expected public key mismatch detection
    await expect(
      coreCryptoService.decryptKeyBackup({
        userId: aliceBootstrap.identity.user_id,
        keyVersion: aliceBootstrap.identity.key_version,
        recoveryPassphrase,
        encryptedBlobB64: aliceBootstrap.backup.encrypted_blob_b64,
        cipherNonceB64: aliceBootstrap.backup.cipher_nonce_b64,
        kdfSaltB64: aliceBootstrap.backup.kdf_salt_b64,
        kdfParams: aliceBootstrap.backup.kdf_params,
        expectedSignPubB64: bobBootstrap.identity.ik_sign_pub_b64,
      })
    ).rejects.toThrow();

    await expect(
      coreCryptoService.decryptKeyBackup({
        userId: aliceBootstrap.identity.user_id,
        keyVersion: aliceBootstrap.identity.key_version,
        recoveryPassphrase,
        encryptedBlobB64: aliceBootstrap.backup.encrypted_blob_b64,
        cipherNonceB64: aliceBootstrap.backup.cipher_nonce_b64,
        kdfSaltB64: aliceBootstrap.backup.kdf_salt_b64,
        kdfParams: aliceBootstrap.backup.kdf_params,
        expectedDhPubB64: bobBootstrap.identity.ik_dh_pub_b64,
      })
    ).rejects.toThrow();

    // Re-encrypt with a new passphrase
    const newPass = coreCryptoService.generateRecoveryCode();
    const reencrypted = await coreCryptoService.reencryptKeyBackup(
      aliceBootstrap.identity,
      newPass
    );
    const recoveredAgain = await coreCryptoService.decryptKeyBackup({
      userId: aliceBootstrap.identity.user_id,
      keyVersion: aliceBootstrap.identity.key_version,
      recoveryPassphrase: newPass,
      encryptedBlobB64: reencrypted.encrypted_blob_b64,
      cipherNonceB64: reencrypted.cipher_nonce_b64,
      kdfSaltB64: reencrypted.kdf_salt_b64,
      kdfParams: reencrypted.kdf_params,
      expectedSignPubB64: aliceBootstrap.identity.ik_sign_pub_b64,
      expectedDhPubB64: aliceBootstrap.identity.ik_dh_pub_b64,
    });
    expect(recoveredAgain.ik_sign_priv_b64).toBe(aliceBootstrap.identity.ik_sign_priv_b64);
    expect(recoveredAgain.ik_dh_priv_b64).toBe(aliceBootstrap.identity.ik_dh_priv_b64);
  }, 60_000);

  it('computes symmetric 12x5-digit safety numbers', async () => {
    const fpAlice = await coreCryptoService.computeSafetyNumber(
      {
        user_id: aliceBundle.user_id,
        identity_sign_pub_b64: aliceBundle.identity_sign_pub_b64,
        identity_dh_pub_b64: aliceBundle.identity_dh_pub_b64,
      },
      {
        user_id: bobBundle.user_id,
        identity_sign_pub_b64: bobBundle.identity_sign_pub_b64,
        identity_dh_pub_b64: bobBundle.identity_dh_pub_b64,
      }
    );
    const fpBob = await coreCryptoService.computeSafetyNumber(
      {
        user_id: bobBundle.user_id,
        identity_sign_pub_b64: bobBundle.identity_sign_pub_b64,
        identity_dh_pub_b64: bobBundle.identity_dh_pub_b64,
      },
      {
        user_id: aliceBundle.user_id,
        identity_sign_pub_b64: aliceBundle.identity_sign_pub_b64,
        identity_dh_pub_b64: aliceBundle.identity_dh_pub_b64,
      }
    );

    expect(fpAlice).toBe(fpBob);
    expect(fpAlice).toMatch(/^\d{5}( \d{5}){11}$/);

    const fpAliceCarol = await coreCryptoService.computeSafetyNumber(
      {
        user_id: aliceBundle.user_id,
        identity_sign_pub_b64: aliceBundle.identity_sign_pub_b64,
        identity_dh_pub_b64: aliceBundle.identity_dh_pub_b64,
      },
      {
        user_id: carolBundle.user_id,
        identity_sign_pub_b64: carolBundle.identity_sign_pub_b64,
        identity_dh_pub_b64: carolBundle.identity_dh_pub_b64,
      }
    );
    expect(fpAliceCarol).not.toBe(fpAlice);
  });

  it('encrypts and decrypts direct messages in both directions (including self-decryption) and blocks tampering/replay', async () => {
    const convId = 'conv-dm-alice-bob';
    const msgId1 = 'msg-001';
    const body1 = '下午三点开会，记得准时到 🚀👍🏽 👨‍👩‍👧‍👦 こんにちは مرحبا <script>alert(1)</script>';

    // Alice -> Bob
    const enc1 = await cryptoService.encryptDirectMessage({
      myIdentity: aliceBootstrap.identity,
      peerBundle: bobBundle,
      conversationId: convId,
      clientMsgId: msgId1,
      body: body1,
    });
    expect(enc1.key_meta).toEqual({ sender_key_version: 2, peer_key_version: 5 });

    // Bob decrypts Alice's message
    const decByBob = await cryptoService.decryptDirectMessage({
      myIdentity: bobBootstrap.identity,
      peerBundle: aliceBundle,
      conversationId: convId,
      senderId: aliceBootstrap.identity.user_id,
      clientMsgId: msgId1,
      keyMeta: enc1.key_meta!,
      ciphertextB64: enc1.ciphertext_b64,
      nonceB64: enc1.nonce_b64,
      msgSaltB64: enc1.msg_salt_b64,
    });
    expect(decByBob).toEqual({ v: 1, type: 'text', body: body1 });

    // Alice decrypts her OWN sent message
    const decByAliceSelf = await cryptoService.decryptDirectMessage({
      myIdentity: aliceBootstrap.identity,
      peerBundle: bobBundle,
      conversationId: convId,
      senderId: aliceBootstrap.identity.user_id,
      clientMsgId: msgId1,
      keyMeta: enc1.key_meta!,
      ciphertextB64: enc1.ciphertext_b64,
      nonceB64: enc1.nonce_b64,
      msgSaltB64: enc1.msg_salt_b64,
    });
    expect(decByAliceSelf).toEqual({ v: 1, type: 'text', body: body1 });

    // Bob -> Alice (reverse direction with asymmetric key versions)
    const msgId2 = 'msg-002';
    const body2 = '收到，没问题 🎉';
    const enc2 = await cryptoService.encryptDirectMessage({
      myIdentity: bobBootstrap.identity,
      peerBundle: aliceBundle,
      conversationId: convId,
      clientMsgId: msgId2,
      body: body2,
    });
    expect(enc2.key_meta).toEqual({ sender_key_version: 5, peer_key_version: 2 });

    const dec2ByAlice = await cryptoService.decryptDirectMessage({
      myIdentity: aliceBootstrap.identity,
      peerBundle: bobBundle,
      conversationId: convId,
      senderId: bobBootstrap.identity.user_id,
      clientMsgId: msgId2,
      keyMeta: enc2.key_meta!,
      ciphertextB64: enc2.ciphertext_b64,
      nonceB64: enc2.nonce_b64,
      msgSaltB64: enc2.msg_salt_b64,
    });
    expect(dec2ByAlice.body).toBe(body2);

    const dec2ByBobSelf = await cryptoService.decryptDirectMessage({
      myIdentity: bobBootstrap.identity,
      peerBundle: aliceBundle,
      conversationId: convId,
      senderId: bobBootstrap.identity.user_id,
      clientMsgId: msgId2,
      keyMeta: enc2.key_meta!,
      ciphertextB64: enc2.ciphertext_b64,
      nonceB64: enc2.nonce_b64,
      msgSaltB64: enc2.msg_salt_b64,
    });
    expect(dec2ByBobSelf.body).toBe(body2);

    // Tampered ciphertext rejected
    await expect(
      cryptoService.decryptDirectMessage({
        myIdentity: bobBootstrap.identity,
        peerBundle: aliceBundle,
        conversationId: convId,
        senderId: aliceBootstrap.identity.user_id,
        clientMsgId: msgId1,
        keyMeta: enc1.key_meta!,
        ciphertextB64: flipFirstByteB64(enc1.ciphertext_b64),
        nonceB64: enc1.nonce_b64,
        msgSaltB64: enc1.msg_salt_b64,
      })
    ).rejects.toThrow();

    // Cross-conversation replay (different conversationId) rejected
    await expect(
      cryptoService.decryptDirectMessage({
        myIdentity: bobBootstrap.identity,
        peerBundle: aliceBundle,
        conversationId: 'conv-other',
        senderId: aliceBootstrap.identity.user_id,
        clientMsgId: msgId1,
        keyMeta: enc1.key_meta!,
        ciphertextB64: enc1.ciphertext_b64,
        nonceB64: enc1.nonce_b64,
        msgSaltB64: enc1.msg_salt_b64,
      })
    ).rejects.toThrow();

    // Replay with swapped senderId rejected
    await expect(
      cryptoService.decryptDirectMessage({
        myIdentity: bobBootstrap.identity,
        peerBundle: aliceBundle,
        conversationId: convId,
        senderId: bobBootstrap.identity.user_id,
        clientMsgId: msgId1,
        keyMeta: enc1.key_meta!,
        ciphertextB64: enc1.ciphertext_b64,
        nonceB64: enc1.nonce_b64,
        msgSaltB64: enc1.msg_salt_b64,
      })
    ).rejects.toThrow();

    // Replay with modified clientMsgId rejected
    await expect(
      cryptoService.decryptDirectMessage({
        myIdentity: bobBootstrap.identity,
        peerBundle: aliceBundle,
        conversationId: convId,
        senderId: aliceBootstrap.identity.user_id,
        clientMsgId: 'msg-replayed',
        keyMeta: enc1.key_meta!,
        ciphertextB64: enc1.ciphertext_b64,
        nonceB64: enc1.nonce_b64,
        msgSaltB64: enc1.msg_salt_b64,
      })
    ).rejects.toThrow();

    // Invalid whitespace-only body rejected on encrypt
    await expect(
      cryptoService.encryptDirectMessage({
        myIdentity: aliceBootstrap.identity,
        peerBundle: bobBundle,
        conversationId: convId,
        clientMsgId: 'msg-empty',
        body: '   ',
      })
    ).rejects.toThrow();
  });

  it('seals/opens multi-member group key envelopes, encrypts/decrypts group messages, and blocks forgery/replay', async () => {
    const groupId = 'group-eng-01';
    const epoch = 1;

    const { groupKeyB64, envelopes } = await cryptoService.createGroupKeyAndEnvelopes({
      myIdentity: aliceBootstrap.identity,
      groupId,
      epoch,
      memberBundles: [aliceBundle, bobBundle, carolBundle],
    });
    expect(fromBase64(groupKeyB64).byteLength).toBe(32);
    expect(envelopes).toHaveLength(3);

    const toDto = (idx: number): GroupKeyEnvelopeDTO => ({
      ...envelopes[idx],
      group_id: groupId,
      key_epoch: epoch,
      sender_user_id: aliceBootstrap.identity.user_id,
      created_at_ms: Date.now(),
    });

    const aliceOpenedKey = await cryptoService.openGroupKeyEnvelope({
      myIdentity: aliceBootstrap.identity,
      senderBundle: aliceBundle,
      envelope: toDto(0),
    });
    const bobOpenedKey = await cryptoService.openGroupKeyEnvelope({
      myIdentity: bobBootstrap.identity,
      senderBundle: aliceBundle,
      envelope: toDto(1),
    });
    const carolOpenedKey = await cryptoService.openGroupKeyEnvelope({
      myIdentity: carolBootstrap.identity,
      senderBundle: aliceBundle,
      envelope: toDto(2),
    });

    expect(aliceOpenedKey).toBe(groupKeyB64);
    expect(bobOpenedKey).toBe(groupKeyB64);
    expect(carolOpenedKey).toBe(groupKeyB64);

    // Forged envelope signature rejected
    const bobEnvDto = toDto(1);
    await expect(
      cryptoService.openGroupKeyEnvelope({
        myIdentity: bobBootstrap.identity,
        senderBundle: aliceBundle,
        envelope: {
          ...bobEnvDto,
          signature_b64: flipFirstByteB64(bobEnvDto.signature_b64),
        },
      })
    ).rejects.toThrow();

    // Tampered envelope group_id rejected
    await expect(
      cryptoService.openGroupKeyEnvelope({
        myIdentity: bobBootstrap.identity,
        senderBundle: aliceBundle,
        envelope: {
          ...bobEnvDto,
          group_id: 'group-hijacked',
        },
      })
    ).rejects.toThrow();

    // Non-recipient (Dave) cannot open Bob's envelope
    await expect(
      cryptoService.openGroupKeyEnvelope({
        myIdentity: daveBootstrap.identity,
        senderBundle: aliceBundle,
        envelope: bobEnvDto,
      })
    ).rejects.toThrow();

    // Group message encrypt / decrypt
    const grpMsgBody = '群里同步一下进度 🚧✨🔥';
    const grpEnc = await cryptoService.encryptGroupMessage({
      groupKeyB64: bobOpenedKey,
      groupId,
      epoch,
      senderId: bobBootstrap.identity.user_id,
      clientMsgId: 'grp-msg-1',
      body: grpMsgBody,
    });
    expect(grpEnc.key_meta).toBeNull();

    const grpDecByCarol = await cryptoService.decryptGroupMessage({
      groupKeyB64: carolOpenedKey,
      groupId,
      epoch,
      senderId: bobBootstrap.identity.user_id,
      clientMsgId: 'grp-msg-1',
      ciphertextB64: grpEnc.ciphertext_b64,
      nonceB64: grpEnc.nonce_b64,
      msgSaltB64: grpEnc.msg_salt_b64,
    });
    expect(grpDecByCarol).toEqual({ v: 1, type: 'text', body: grpMsgBody });

    // Cross-epoch replay rejected
    await expect(
      cryptoService.decryptGroupMessage({
        groupKeyB64: carolOpenedKey,
        groupId,
        epoch: epoch + 1,
        senderId: bobBootstrap.identity.user_id,
        clientMsgId: 'grp-msg-1',
        ciphertextB64: grpEnc.ciphertext_b64,
        nonceB64: grpEnc.nonce_b64,
        msgSaltB64: grpEnc.msg_salt_b64,
      })
    ).rejects.toThrow();

    // Cross-group replay rejected
    await expect(
      cryptoService.decryptGroupMessage({
        groupKeyB64: carolOpenedKey,
        groupId: 'group-other',
        epoch,
        senderId: bobBootstrap.identity.user_id,
        clientMsgId: 'grp-msg-1',
        ciphertextB64: grpEnc.ciphertext_b64,
        nonceB64: grpEnc.nonce_b64,
        msgSaltB64: grpEnc.msg_salt_b64,
      })
    ).rejects.toThrow();

    // Forward secrecy after member removal (epoch 2 only includes Alice & Bob)
    const epoch2 = await cryptoService.createGroupKeyAndEnvelopes({
      myIdentity: aliceBootstrap.identity,
      groupId,
      epoch: 2,
      memberBundles: [aliceBundle, bobBundle],
    });
    const epoch2Msg = await cryptoService.encryptGroupMessage({
      groupKeyB64: epoch2.groupKeyB64,
      groupId,
      epoch: 2,
      senderId: aliceBootstrap.identity.user_id,
      clientMsgId: 'grp-msg-2',
      body: 'Carol 已退群后的新消息',
    });

    // Carol with old epoch 1 key cannot decrypt epoch 2 message
    await expect(
      cryptoService.decryptGroupMessage({
        groupKeyB64: carolOpenedKey,
        groupId,
        epoch: 2,
        senderId: aliceBootstrap.identity.user_id,
        clientMsgId: 'grp-msg-2',
        ciphertextB64: epoch2Msg.ciphertext_b64,
        nonceB64: epoch2Msg.nonce_b64,
        msgSaltB64: epoch2Msg.msg_salt_b64,
      })
    ).rejects.toThrow();
  });
});
