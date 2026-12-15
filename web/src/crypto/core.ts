import { ed25519, x25519 } from '@noble/curves/ed25519';
import { argon2id } from '@noble/hashes/argon2';
import { sha256 } from '@noble/hashes/sha2';
import type {
  DmKeyMeta,
  GroupKeyEnvelopeDTO,
  GroupKeyEnvelopeInput,
  KdfParamsDTO,
  KeyBundleDTO,
} from '../api/types';
import {
  MAX_CIPHERTEXT_BYTES,
  MAX_MESSAGE_CODEPOINTS,
  bytesToUtf8,
  concatBytes,
  constantTimeEqual,
  countUnicodeCodePoints,
  fromBase64,
  randomBytes,
  toBase64,
  toBufferSource,
  utf8ToBytes,
  validateMessageBody,
} from './encoding';
import type {
  BootstrapCryptoBundle,
  CryptoService,
  EncryptedMessageOutput,
  LocalIdentityKeys,
  PlaintextMessagePayload,
} from './types';

const AUTH_SALT_PREFIX = utf8ToBytes('chat-auth-v1:');
const BACKUP_SALT_PREFIX = utf8ToBytes('chat-backup-v1:');
const DM_ROOT_SALT = utf8ToBytes('chat-dm-root-v1');
const GK_WRAP_SALT = utf8ToBytes('chat-gk-wrap-v1');
const FINGERPRINT_PREFIX = utf8ToBytes('chat-fp-v1:');

const AUTH_KDF_PARAMS = { m: 32768, t: 2, p: 1, dkLen: 32 } as const;
const DEFAULT_BACKUP_KDF_PARAMS: KdfParamsDTO = { m: 65536, t: 3, p: 1 };

// 32 unambiguous uppercase alphanumeric characters (5 bits/char, exact divisor of 256 -> zero modulo bias)
// 24 characters = 120 bits of CSPRNG entropy, formatted as 6 groups of 4 chars
const RECOVERY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const RECOVERY_GROUPS = 6;
const RECOVERY_GROUP_LEN = 4;

interface BackupPlaintextV1 {
  v: 1;
  ik_sign_priv_b64: string;
  ik_dh_priv_b64: string;
  created_at_ms: number;
}

function getSubtleCrypto(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error(
      'Web Crypto API (crypto.subtle) is unavailable; ensure HTTPS or localhost secure context'
    );
  }
  return subtle;
}

function assertByteLength(bytes: Uint8Array, expected: number, label: string): void {
  if (bytes.byteLength !== expected) {
    throw new Error(`Invalid ${label} length: expected ${expected} bytes, got ${bytes.byteLength}`);
  }
}

function assertPositiveInt(value: number, label: string): void {
  if (!Number.isInteger(value) || value < 1) {
    throw new Error(`Invalid ${label}: must be a positive integer`);
  }
}

function validateKdfParams(params: KdfParamsDTO): void {
  if (
    !Number.isInteger(params.m) ||
    params.m < 8 ||
    params.m > 524288 ||
    !Number.isInteger(params.t) ||
    params.t < 1 ||
    params.t > 20 ||
    !Number.isInteger(params.p) ||
    params.p < 1 ||
    params.p > 8
  ) {
    throw new Error('Invalid Argon2id KDF parameters');
  }
}

async function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  lengthBytes: number
): Promise<Uint8Array<ArrayBuffer>> {
  const subtle = getSubtleCrypto();
  const baseKey = await subtle.importKey('raw', toBufferSource(ikm), 'HKDF', false, ['deriveBits']);
  const derivedBits = await subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: toBufferSource(salt),
      info: toBufferSource(info),
    },
    baseKey,
    lengthBytes * 8
  );
  return new Uint8Array(derivedBits);
}

async function aesGcmEncrypt(
  keyBytes: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array
): Promise<Uint8Array<ArrayBuffer>> {
  assertByteLength(keyBytes, 32, 'AES-256-GCM key');
  assertByteLength(nonce, 12, 'AES-256-GCM nonce');
  const subtle = getSubtleCrypto();
  const key = await subtle.importKey('raw', toBufferSource(keyBytes), { name: 'AES-GCM' }, false, [
    'encrypt',
  ]);
  const encrypted = await subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: toBufferSource(nonce),
      additionalData: toBufferSource(aad),
      tagLength: 128,
    },
    key,
    toBufferSource(plaintext)
  );
  return new Uint8Array(encrypted);
}

async function aesGcmDecrypt(
  keyBytes: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  aad: Uint8Array
): Promise<Uint8Array<ArrayBuffer>> {
  assertByteLength(keyBytes, 32, 'AES-256-GCM key');
  assertByteLength(nonce, 12, 'AES-256-GCM nonce');
  if (ciphertext.byteLength < 16) {
    throw new Error('Invalid AES-256-GCM ciphertext length');
  }
  const subtle = getSubtleCrypto();
  const key = await subtle.importKey('raw', toBufferSource(keyBytes), { name: 'AES-GCM' }, false, [
    'decrypt',
  ]);
  const decrypted = await subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: toBufferSource(nonce),
      additionalData: toBufferSource(aad),
      tagLength: 128,
    },
    key,
    toBufferSource(ciphertext)
  );
  return new Uint8Array(decrypted);
}

function buildIdentityDhSignInput(
  userId: string,
  keyVersion: number,
  identityDhPub: Uint8Array
): Uint8Array<ArrayBuffer> {
  return concatBytes(utf8ToBytes(`chat-ik-dh-v1:${userId}:${keyVersion}:`), identityDhPub);
}

function buildGroupEnvelopeSignInput(
  groupId: string,
  epoch: number,
  senderUserId: string,
  recipientUserId: string,
  ephemeralPub: Uint8Array,
  envNonce: Uint8Array,
  encryptedGroupKey: Uint8Array
): Uint8Array<ArrayBuffer> {
  return concatBytes(
    utf8ToBytes(`chat-gk-env-v1:${groupId}:${epoch}:${senderUserId}:${recipientUserId}:`),
    ephemeralPub,
    envNonce,
    encryptedGroupKey
  );
}

function buildDmPairInfo(
  userAId: string,
  verA: number,
  userBId: string,
  verB: number
): Uint8Array<ArrayBuffer> {
  if (userAId <= userBId) {
    return utf8ToBytes(`${userAId}:${userBId}:v${verA}:${verB}`);
  }
  return utf8ToBytes(`${userBId}:${userAId}:v${verB}:${verA}`);
}

function parsePlaintextMessagePayload(bytes: Uint8Array): PlaintextMessagePayload {
  let raw: unknown;
  try {
    raw = JSON.parse(bytesToUtf8(bytes));
  } catch {
    throw new Error('Decrypted message payload is not valid UTF-8 JSON');
  }
  if (typeof raw !== 'object' || raw === null) {
    throw new Error('Decrypted message payload must be an object');
  }
  const candidate = raw as Record<string, unknown>;
  if (candidate.v !== 1 || candidate.type !== 'text' || typeof candidate.body !== 'string') {
    throw new Error('Unsupported or malformed message payload schema');
  }
  return {
    v: 1,
    type: 'text',
    body: candidate.body,
  };
}

function parseBackupPlaintext(bytes: Uint8Array): BackupPlaintextV1 {
  let raw: unknown;
  try {
    raw = JSON.parse(bytesToUtf8(bytes));
  } catch {
    throw new Error('Decrypted key backup is not valid UTF-8 JSON');
  }
  if (typeof raw !== 'object' || raw === null) {
    throw new Error('Decrypted key backup must be an object');
  }
  const candidate = raw as Record<string, unknown>;
  if (
    candidate.v !== 1 ||
    typeof candidate.ik_sign_priv_b64 !== 'string' ||
    typeof candidate.ik_dh_priv_b64 !== 'string'
  ) {
    throw new Error('Unsupported or malformed key backup payload');
  }
  const createdAtMs =
    typeof candidate.created_at_ms === 'number' && Number.isFinite(candidate.created_at_ms)
      ? candidate.created_at_ms
      : typeof candidate.created_at === 'number' && Number.isFinite(candidate.created_at)
        ? candidate.created_at
        : Date.now();
  return {
    v: 1,
    ik_sign_priv_b64: candidate.ik_sign_priv_b64,
    ik_dh_priv_b64: candidate.ik_dh_priv_b64,
    created_at_ms: createdAtMs,
  };
}

/**
 * Checks whether a SHA-256 digest starts with at least `difficulty` leading zero bits.
 */
export function hasLeadingZeroBits(digest: Uint8Array, difficulty: number): boolean {
  if (difficulty <= 0) {
    return true;
  }
  const fullBytes = Math.floor(difficulty / 8);
  const remBits = difficulty % 8;
  if (fullBytes > digest.byteLength || (fullBytes === digest.byteLength && remBits > 0)) {
    return false;
  }
  for (let i = 0; i < fullBytes; i++) {
    if (digest[i] !== 0) {
      return false;
    }
  }
  if (remBits > 0) {
    if ((digest[fullBytes] >>> (8 - remBits)) !== 0) {
      return false;
    }
  }
  return true;
}

export const coreCryptoService: CryptoService = {
  generateAuthSaltB64(): string {
    return toBase64(randomBytes(16));
  },

  async deriveAuthVerifier(password: string, authSaltB64: string): Promise<string> {
    if (typeof password !== 'string' || password.length === 0) {
      throw new Error('Password must be a non-empty string');
    }
    const authSaltBytes = fromBase64(authSaltB64);
    assertByteLength(authSaltBytes, 16, 'auth_salt');
    const saltInput = concatBytes(AUTH_SALT_PREFIX, authSaltBytes);
    const derived = argon2id(utf8ToBytes(password), saltInput, AUTH_KDF_PARAMS);
    return toBase64(derived);
  },

  async solvePow(seed: string, difficulty: number): Promise<string> {
    if (difficulty <= 0) {
      return '0';
    }
    if (!Number.isInteger(difficulty) || difficulty > 256) {
      throw new Error('Invalid PoW difficulty');
    }
    const prefix = `${seed}:`;
    for (let nonce = 0; ; nonce++) {
      const nonceStr = String(nonce);
      const digest = sha256(utf8ToBytes(`${prefix}${nonceStr}`));
      if (hasLeadingZeroBits(digest, difficulty)) {
        return nonceStr;
      }
    }
  },

  generateRecoveryCode(): string {
    const totalChars = RECOVERY_GROUPS * RECOVERY_GROUP_LEN;
    const rand = randomBytes(totalChars);
    const groups: string[] = [];
    for (let g = 0; g < RECOVERY_GROUPS; g++) {
      let chunk = '';
      for (let i = 0; i < RECOVERY_GROUP_LEN; i++) {
        chunk += RECOVERY_ALPHABET[rand[g * RECOVERY_GROUP_LEN + i] & 31];
      }
      groups.push(chunk);
    }
    return groups.join('-');
  },

  async createIdentityAndBackup(
    userId: string,
    keyVersion: number,
    recoveryPassphrase: string
  ): Promise<BootstrapCryptoBundle> {
    if (!userId) {
      throw new Error('userId is required');
    }
    assertPositiveInt(keyVersion, 'keyVersion');
    if (typeof recoveryPassphrase !== 'string' || recoveryPassphrase.length === 0) {
      throw new Error('Recovery passphrase must not be empty');
    }

    const ikSignPriv = randomBytes(32);
    const ikSignPub = ed25519.getPublicKey(ikSignPriv);
    const ikDhPriv = randomBytes(32);
    const ikDhPub = x25519.getPublicKey(ikDhPriv);

    const sigInput = buildIdentityDhSignInput(userId, keyVersion, ikDhPub);
    const dhPubSignature = ed25519.sign(sigInput, ikSignPriv);

    const identity: LocalIdentityKeys = {
      user_id: userId,
      key_version: keyVersion,
      ik_sign_priv_b64: toBase64(ikSignPriv),
      ik_sign_pub_b64: toBase64(ikSignPub),
      ik_dh_priv_b64: toBase64(ikDhPriv),
      ik_dh_pub_b64: toBase64(ikDhPub),
      dh_pub_signature_b64: toBase64(dhPubSignature),
      created_at_ms: Date.now(),
    };

    const backup = await coreCryptoService.reencryptKeyBackup(identity, recoveryPassphrase);
    return { identity, backup };
  },

  async reencryptKeyBackup(
    identity: LocalIdentityKeys,
    recoveryPassphrase: string
  ): Promise<BootstrapCryptoBundle['backup']> {
    if (!identity.user_id) {
      throw new Error('identity.user_id is required');
    }
    assertPositiveInt(identity.key_version, 'identity.key_version');
    if (typeof recoveryPassphrase !== 'string' || recoveryPassphrase.length === 0) {
      throw new Error('Recovery passphrase must not be empty');
    }

    const ikSignPriv = fromBase64(identity.ik_sign_priv_b64);
    const ikDhPriv = fromBase64(identity.ik_dh_priv_b64);
    assertByteLength(ikSignPriv, 32, 'ik_sign_priv');
    assertByteLength(ikDhPriv, 32, 'ik_dh_priv');

    const kdfSalt = randomBytes(32);
    const cipherNonce = randomBytes(12);
    const kdfParams: KdfParamsDTO = { ...DEFAULT_BACKUP_KDF_PARAMS };

    const saltInput = concatBytes(BACKUP_SALT_PREFIX, kdfSalt);
    const kek = argon2id(utf8ToBytes(recoveryPassphrase), saltInput, {
      m: kdfParams.m,
      t: kdfParams.t,
      p: kdfParams.p,
      dkLen: 32,
    });

    const payload: BackupPlaintextV1 = {
      v: 1,
      ik_sign_priv_b64: identity.ik_sign_priv_b64,
      ik_dh_priv_b64: identity.ik_dh_priv_b64,
      created_at_ms: identity.created_at_ms,
    };

    const aad = utf8ToBytes(`key-backup-v1:${identity.user_id}:${identity.key_version}`);
    const encryptedBlob = await aesGcmEncrypt(
      kek,
      cipherNonce,
      utf8ToBytes(JSON.stringify(payload)),
      aad
    );

    return {
      encrypted_blob_b64: toBase64(encryptedBlob),
      cipher_nonce_b64: toBase64(cipherNonce),
      kdf_alg: 'argon2id',
      kdf_salt_b64: toBase64(kdfSalt),
      kdf_params: kdfParams,
    };
  },

  async decryptKeyBackup(params: {
    userId: string;
    keyVersion: number;
    recoveryPassphrase: string;
    encryptedBlobB64: string;
    cipherNonceB64: string;
    kdfSaltB64: string;
    kdfParams: KdfParamsDTO;
    expectedSignPubB64?: string;
    expectedDhPubB64?: string;
  }): Promise<LocalIdentityKeys> {
    if (!params.userId) {
      throw new Error('userId is required');
    }
    assertPositiveInt(params.keyVersion, 'keyVersion');
    if (typeof params.recoveryPassphrase !== 'string' || params.recoveryPassphrase.length === 0) {
      throw new Error('Recovery passphrase must not be empty');
    }
    validateKdfParams(params.kdfParams);

    const kdfSalt = fromBase64(params.kdfSaltB64);
    assertByteLength(kdfSalt, 32, 'kdf_salt');
    const cipherNonce = fromBase64(params.cipherNonceB64);
    assertByteLength(cipherNonce, 12, 'cipher_nonce');
    const encryptedBlob = fromBase64(params.encryptedBlobB64);

    const saltInput = concatBytes(BACKUP_SALT_PREFIX, kdfSalt);
    const kek = argon2id(utf8ToBytes(params.recoveryPassphrase), saltInput, {
      m: params.kdfParams.m,
      t: params.kdfParams.t,
      p: params.kdfParams.p,
      dkLen: 32,
    });

    const aad = utf8ToBytes(`key-backup-v1:${params.userId}:${params.keyVersion}`);
    let plaintextBytes: Uint8Array<ArrayBuffer>;
    try {
      plaintextBytes = await aesGcmDecrypt(kek, cipherNonce, encryptedBlob, aad);
    } catch {
      throw new Error('Failed to decrypt key backup: invalid recovery passphrase or corrupted backup');
    }

    const parsed = parseBackupPlaintext(plaintextBytes);
    const ikSignPriv = fromBase64(parsed.ik_sign_priv_b64);
    const ikDhPriv = fromBase64(parsed.ik_dh_priv_b64);
    assertByteLength(ikSignPriv, 32, 'ik_sign_priv');
    assertByteLength(ikDhPriv, 32, 'ik_dh_priv');

    const ikSignPub = ed25519.getPublicKey(ikSignPriv);
    const ikDhPub = x25519.getPublicKey(ikDhPriv);

    if (params.expectedSignPubB64 !== undefined) {
      const expectedSignPub = fromBase64(params.expectedSignPubB64);
      if (!constantTimeEqual(ikSignPub, expectedSignPub)) {
        throw new Error('Recovered signing public key does not match expected public key');
      }
    }
    if (params.expectedDhPubB64 !== undefined) {
      const expectedDhPub = fromBase64(params.expectedDhPubB64);
      if (!constantTimeEqual(ikDhPub, expectedDhPub)) {
        throw new Error('Recovered DH public key does not match expected public key');
      }
    }

    const sigInput = buildIdentityDhSignInput(params.userId, params.keyVersion, ikDhPub);
    const dhPubSignature = ed25519.sign(sigInput, ikSignPriv);

    return {
      user_id: params.userId,
      key_version: params.keyVersion,
      ik_sign_priv_b64: toBase64(ikSignPriv),
      ik_sign_pub_b64: toBase64(ikSignPub),
      ik_dh_priv_b64: toBase64(ikDhPriv),
      ik_dh_pub_b64: toBase64(ikDhPub),
      dh_pub_signature_b64: toBase64(dhPubSignature),
      created_at_ms: parsed.created_at_ms,
    };
  },

  async verifyKeyBundle(bundle: KeyBundleDTO): Promise<boolean> {
    try {
      if (!bundle.user_id || !Number.isInteger(bundle.key_version) || bundle.key_version < 1) {
        return false;
      }
      const signPub = fromBase64(bundle.identity_sign_pub_b64);
      const dhPub = fromBase64(bundle.identity_dh_pub_b64);
      const sig = fromBase64(bundle.dh_pub_signature_b64);
      if (signPub.byteLength !== 32 || dhPub.byteLength !== 32 || sig.byteLength !== 64) {
        return false;
      }
      const msg = buildIdentityDhSignInput(bundle.user_id, bundle.key_version, dhPub);
      return ed25519.verify(sig, msg, signPub);
    } catch {
      return false;
    }
  },

  async computeSafetyNumber(
    me: { user_id: string; identity_sign_pub_b64: string; identity_dh_pub_b64: string },
    peer: { user_id: string; identity_sign_pub_b64: string; identity_dh_pub_b64: string }
  ): Promise<string> {
    const [low, high] =
      me.user_id < peer.user_id ||
      (me.user_id === peer.user_id && me.identity_sign_pub_b64 <= peer.identity_sign_pub_b64)
        ? [me, peer]
        : [peer, me];

    const lowSign = fromBase64(low.identity_sign_pub_b64);
    const lowDh = fromBase64(low.identity_dh_pub_b64);
    const highSign = fromBase64(high.identity_sign_pub_b64);
    const highDh = fromBase64(high.identity_dh_pub_b64);

    assertByteLength(lowSign, 32, 'low identity_sign_pub');
    assertByteLength(lowDh, 32, 'low identity_dh_pub');
    assertByteLength(highSign, 32, 'high identity_sign_pub');
    assertByteLength(highDh, 32, 'high identity_dh_pub');

    const input = concatBytes(
      FINGERPRINT_PREFIX,
      utf8ToBytes(low.user_id),
      lowSign,
      lowDh,
      utf8ToBytes(high.user_id),
      highSign,
      highDh
    );
    const digest = sha256(input);

    // 12 groups of 5 decimal digits from the first 24 bytes (each 2-byte big-endian uint16 % 100000)
    const groups: string[] = [];
    for (let i = 0; i < 12; i++) {
      const value = ((digest[i * 2] << 8) | digest[i * 2 + 1]) >>> 0;
      groups.push(String(value % 100000).padStart(5, '0'));
    }
    return groups.join(' ');
  },

  async encryptDirectMessage(params: {
    myIdentity: LocalIdentityKeys;
    peerBundle: KeyBundleDTO;
    conversationId: string;
    clientMsgId: string;
    body: string;
  }): Promise<EncryptedMessageOutput> {
    const validation = validateMessageBody(params.body);
    if (!validation.ok || countUnicodeCodePoints(params.body) > MAX_MESSAGE_CODEPOINTS) {
      throw new Error(validation.error ?? `消息长度超出上限（最多 ${MAX_MESSAGE_CODEPOINTS} 个字符）`);
    }

    const peerBundleValid = await coreCryptoService.verifyKeyBundle(params.peerBundle);
    if (!peerBundleValid) {
      throw new Error('Peer key bundle signature verification failed');
    }

    const myDhPriv = fromBase64(params.myIdentity.ik_dh_priv_b64);
    const peerDhPub = fromBase64(params.peerBundle.identity_dh_pub_b64);
    assertByteLength(myDhPriv, 32, 'my ik_dh_priv');
    assertByteLength(peerDhPub, 32, 'peer identity_dh_pub');

    const senderKeyVer = params.myIdentity.key_version;
    const peerKeyVer = params.peerBundle.key_version;

    const sharedSecret = x25519.getSharedSecret(myDhPriv, peerDhPub);
    const pairInfo = buildDmPairInfo(
      params.myIdentity.user_id,
      senderKeyVer,
      params.peerBundle.user_id,
      peerKeyVer
    );
    const convRootKey = await hkdfSha256(sharedSecret, DM_ROOT_SALT, pairInfo, 32);

    const msgSalt = randomBytes(32);
    const nonce = randomBytes(12);
    const msgKey = await hkdfSha256(
      convRootKey,
      msgSalt,
      utf8ToBytes(`chat-dm-msg-v1:${params.conversationId}:${params.clientMsgId}`),
      32
    );

    const aad = utf8ToBytes(
      `dm:v1:${params.conversationId}:${params.myIdentity.user_id}:${params.clientMsgId}:${senderKeyVer}:${peerKeyVer}`
    );

    const payload: PlaintextMessagePayload = {
      v: 1,
      type: 'text',
      body: params.body,
    };
    const ciphertext = await aesGcmEncrypt(
      msgKey,
      nonce,
      utf8ToBytes(JSON.stringify(payload)),
      aad
    );
    if (ciphertext.byteLength > MAX_CIPHERTEXT_BYTES) {
      throw new Error(
        `Encrypted message exceeds maximum allowed size (${MAX_CIPHERTEXT_BYTES} bytes)`
      );
    }

    const keyMeta: DmKeyMeta = {
      sender_key_version: senderKeyVer,
      peer_key_version: peerKeyVer,
    };

    return {
      ciphertext_b64: toBase64(ciphertext),
      nonce_b64: toBase64(nonce),
      msg_salt_b64: toBase64(msgSalt),
      key_meta: keyMeta,
    };
  },

  async decryptDirectMessage(params: {
    myIdentity: LocalIdentityKeys;
    peerBundle: KeyBundleDTO;
    conversationId: string;
    senderId: string;
    clientMsgId: string;
    keyMeta: DmKeyMeta;
    ciphertextB64: string;
    nonceB64: string;
    msgSaltB64: string;
  }): Promise<PlaintextMessagePayload> {
    const peerBundleValid = await coreCryptoService.verifyKeyBundle(params.peerBundle);
    if (!peerBundleValid) {
      throw new Error('Peer key bundle signature verification failed');
    }

    const isSelfSent = params.senderId === params.myIdentity.user_id;
    const isPeerSent = params.senderId === params.peerBundle.user_id;
    if (!isSelfSent && !isPeerSent) {
      throw new Error('Message senderId does not match direct conversation participants');
    }

    const myExpectedKeyVer = isSelfSent
      ? params.keyMeta.sender_key_version
      : params.keyMeta.peer_key_version;
    const peerExpectedKeyVer = isSelfSent
      ? params.keyMeta.peer_key_version
      : params.keyMeta.sender_key_version;

    const myDhPriv = fromBase64(params.myIdentity.ik_dh_priv_b64);
    const peerDhPub = fromBase64(params.peerBundle.identity_dh_pub_b64);
    const msgSalt = fromBase64(params.msgSaltB64);
    const nonce = fromBase64(params.nonceB64);
    const ciphertext = fromBase64(params.ciphertextB64);

    assertByteLength(myDhPriv, 32, 'my ik_dh_priv');
    assertByteLength(peerDhPub, 32, 'peer identity_dh_pub');
    assertByteLength(msgSalt, 32, 'msg_salt');
    assertByteLength(nonce, 12, 'nonce');
    if (ciphertext.byteLength > MAX_CIPHERTEXT_BYTES) {
      throw new Error('Ciphertext exceeds maximum allowed size');
    }

    const sharedSecret = x25519.getSharedSecret(myDhPriv, peerDhPub);
    const pairInfo = buildDmPairInfo(
      params.myIdentity.user_id,
      myExpectedKeyVer,
      params.peerBundle.user_id,
      peerExpectedKeyVer
    );
    const convRootKey = await hkdfSha256(sharedSecret, DM_ROOT_SALT, pairInfo, 32);

    const msgKey = await hkdfSha256(
      convRootKey,
      msgSalt,
      utf8ToBytes(`chat-dm-msg-v1:${params.conversationId}:${params.clientMsgId}`),
      32
    );

    const aad = utf8ToBytes(
      `dm:v1:${params.conversationId}:${params.senderId}:${params.clientMsgId}:${params.keyMeta.sender_key_version}:${params.keyMeta.peer_key_version}`
    );

    const plaintextBytes = await aesGcmDecrypt(msgKey, nonce, ciphertext, aad);
    return parsePlaintextMessagePayload(plaintextBytes);
  },

  async createGroupKeyAndEnvelopes(params: {
    myIdentity: LocalIdentityKeys;
    groupId: string;
    epoch: number;
    memberBundles: KeyBundleDTO[];
  }): Promise<{
    groupKeyB64: string;
    envelopes: GroupKeyEnvelopeInput[];
  }> {
    if (!params.groupId) {
      throw new Error('groupId is required');
    }
    assertPositiveInt(params.epoch, 'epoch');
    if (params.memberBundles.length === 0) {
      throw new Error('memberBundles must not be empty');
    }

    const mySignPriv = fromBase64(params.myIdentity.ik_sign_priv_b64);
    assertByteLength(mySignPriv, 32, 'my ik_sign_priv');

    const groupKey = randomBytes(32);
    const envelopes: GroupKeyEnvelopeInput[] = [];
    const seenRecipients = new Set<string>();

    for (const member of params.memberBundles) {
      if (seenRecipients.has(member.user_id)) {
        throw new Error(`Duplicate recipient in memberBundles: ${member.user_id}`);
      }
      seenRecipients.add(member.user_id);

      const bundleValid = await coreCryptoService.verifyKeyBundle(member);
      if (!bundleValid) {
        throw new Error(`Invalid key bundle signature for member ${member.user_id}`);
      }

      const recipientDhPub = fromBase64(member.identity_dh_pub_b64);
      assertByteLength(recipientDhPub, 32, 'recipient identity_dh_pub');

      const ephPriv = randomBytes(32);
      const ephPub = x25519.getPublicKey(ephPriv);
      const wrapShared = x25519.getSharedSecret(ephPriv, recipientDhPub);
      const wrapKey = await hkdfSha256(
        wrapShared,
        GK_WRAP_SALT,
        utf8ToBytes(`${params.groupId}:${params.epoch}:${member.user_id}`),
        32
      );

      const envNonce = randomBytes(12);
      const envAad = utf8ToBytes(
        `${params.groupId}:${params.epoch}:${params.myIdentity.user_id}:${member.user_id}`
      );
      const encryptedGroupKey = await aesGcmEncrypt(wrapKey, envNonce, groupKey, envAad);

      const sigInput = buildGroupEnvelopeSignInput(
        params.groupId,
        params.epoch,
        params.myIdentity.user_id,
        member.user_id,
        ephPub,
        envNonce,
        encryptedGroupKey
      );
      const signature = ed25519.sign(sigInput, mySignPriv);

      envelopes.push({
        recipient_user_id: member.user_id,
        recipient_key_version: member.key_version,
        ephemeral_pub_b64: toBase64(ephPub),
        encrypted_group_key_b64: toBase64(encryptedGroupKey),
        nonce_b64: toBase64(envNonce),
        signature_b64: toBase64(signature),
      });
    }

    return {
      groupKeyB64: toBase64(groupKey),
      envelopes,
    };
  },

  async openGroupKeyEnvelope(params: {
    myIdentity: LocalIdentityKeys;
    senderBundle: KeyBundleDTO;
    envelope: GroupKeyEnvelopeDTO;
  }): Promise<string> {
    const { myIdentity, senderBundle, envelope } = params;

    if (envelope.recipient_user_id !== myIdentity.user_id) {
      throw new Error('Envelope recipient does not match local identity');
    }
    if (envelope.sender_user_id !== senderBundle.user_id) {
      throw new Error('Envelope sender does not match sender key bundle');
    }
    if (envelope.recipient_key_version !== myIdentity.key_version) {
      throw new Error(
        `Envelope key version mismatch: expected ${myIdentity.key_version}, got ${envelope.recipient_key_version}`
      );
    }

    const senderValid = await coreCryptoService.verifyKeyBundle(senderBundle);
    if (!senderValid) {
      throw new Error('Sender key bundle signature verification failed');
    }

    const senderSignPub = fromBase64(senderBundle.identity_sign_pub_b64);
    const ephPub = fromBase64(envelope.ephemeral_pub_b64);
    const envNonce = fromBase64(envelope.nonce_b64);
    const encryptedGroupKey = fromBase64(envelope.encrypted_group_key_b64);
    const signature = fromBase64(envelope.signature_b64);

    assertByteLength(senderSignPub, 32, 'sender identity_sign_pub');
    assertByteLength(ephPub, 32, 'ephemeral_pub');
    assertByteLength(envNonce, 12, 'envelope nonce');
    assertByteLength(signature, 64, 'envelope signature');

    const sigInput = buildGroupEnvelopeSignInput(
      envelope.group_id,
      envelope.key_epoch,
      envelope.sender_user_id,
      envelope.recipient_user_id,
      ephPub,
      envNonce,
      encryptedGroupKey
    );

    if (!ed25519.verify(signature, sigInput, senderSignPub)) {
      throw new Error('Group key envelope signature verification failed');
    }

    const myDhPriv = fromBase64(myIdentity.ik_dh_priv_b64);
    assertByteLength(myDhPriv, 32, 'my ik_dh_priv');

    const wrapShared = x25519.getSharedSecret(myDhPriv, ephPub);
    const wrapKey = await hkdfSha256(
      wrapShared,
      GK_WRAP_SALT,
      utf8ToBytes(`${envelope.group_id}:${envelope.key_epoch}:${envelope.recipient_user_id}`),
      32
    );

    const envAad = utf8ToBytes(
      `${envelope.group_id}:${envelope.key_epoch}:${envelope.sender_user_id}:${envelope.recipient_user_id}`
    );
    const groupKey = await aesGcmDecrypt(wrapKey, envNonce, encryptedGroupKey, envAad);
    assertByteLength(groupKey, 32, 'decrypted group key');

    return toBase64(groupKey);
  },

  async encryptGroupMessage(params: {
    groupKeyB64: string;
    groupId: string;
    epoch: number;
    senderId: string;
    clientMsgId: string;
    body: string;
  }): Promise<EncryptedMessageOutput> {
    const validation = validateMessageBody(params.body);
    if (!validation.ok || countUnicodeCodePoints(params.body) > MAX_MESSAGE_CODEPOINTS) {
      throw new Error(validation.error ?? `消息长度超出上限（最多 ${MAX_MESSAGE_CODEPOINTS} 个字符）`);
    }
    assertPositiveInt(params.epoch, 'epoch');

    const groupKey = fromBase64(params.groupKeyB64);
    assertByteLength(groupKey, 32, 'group key');

    const msgSalt = randomBytes(32);
    const nonce = randomBytes(12);
    const msgKey = await hkdfSha256(
      groupKey,
      msgSalt,
      utf8ToBytes(`chat-grp-msg-v1:${params.groupId}:${params.epoch}:${params.clientMsgId}`),
      32
    );

    const aad = utf8ToBytes(
      `grp:v1:${params.groupId}:${params.epoch}:${params.senderId}:${params.clientMsgId}`
    );

    const payload: PlaintextMessagePayload = {
      v: 1,
      type: 'text',
      body: params.body,
    };
    const ciphertext = await aesGcmEncrypt(
      msgKey,
      nonce,
      utf8ToBytes(JSON.stringify(payload)),
      aad
    );
    if (ciphertext.byteLength > MAX_CIPHERTEXT_BYTES) {
      throw new Error(
        `Encrypted message exceeds maximum allowed size (${MAX_CIPHERTEXT_BYTES} bytes)`
      );
    }

    return {
      ciphertext_b64: toBase64(ciphertext),
      nonce_b64: toBase64(nonce),
      msg_salt_b64: toBase64(msgSalt),
      key_meta: null,
    };
  },

  async decryptGroupMessage(params: {
    groupKeyB64: string;
    groupId: string;
    epoch: number;
    senderId: string;
    clientMsgId: string;
    ciphertextB64: string;
    nonceB64: string;
    msgSaltB64: string;
  }): Promise<PlaintextMessagePayload> {
    assertPositiveInt(params.epoch, 'epoch');

    const groupKey = fromBase64(params.groupKeyB64);
    const msgSalt = fromBase64(params.msgSaltB64);
    const nonce = fromBase64(params.nonceB64);
    const ciphertext = fromBase64(params.ciphertextB64);

    assertByteLength(groupKey, 32, 'group key');
    assertByteLength(msgSalt, 32, 'msg_salt');
    assertByteLength(nonce, 12, 'nonce');
    if (ciphertext.byteLength > MAX_CIPHERTEXT_BYTES) {
      throw new Error('Ciphertext exceeds maximum allowed size');
    }

    const msgKey = await hkdfSha256(
      groupKey,
      msgSalt,
      utf8ToBytes(`chat-grp-msg-v1:${params.groupId}:${params.epoch}:${params.clientMsgId}`),
      32
    );

    const aad = utf8ToBytes(
      `grp:v1:${params.groupId}:${params.epoch}:${params.senderId}:${params.clientMsgId}`
    );

    const plaintextBytes = await aesGcmDecrypt(msgKey, nonce, ciphertext, aad);
    return parsePlaintextMessagePayload(plaintextBytes);
  },
};
