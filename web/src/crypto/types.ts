import type {
  DmKeyMeta,
  GroupKeyEnvelopeDTO,
  GroupKeyEnvelopeInput,
  KdfParamsDTO,
  KeyBundleDTO,
} from '../api/types';

export interface LocalIdentityKeys {
  user_id: string;
  key_version: number;
  ik_sign_priv_b64: string;
  ik_sign_pub_b64: string;
  ik_dh_priv_b64: string;
  ik_dh_pub_b64: string;
  dh_pub_signature_b64: string;
  created_at_ms: number;
}

export interface BootstrapCryptoBundle {
  identity: LocalIdentityKeys;
  backup: {
    encrypted_blob_b64: string;
    cipher_nonce_b64: string;
    kdf_alg: 'argon2id';
    kdf_salt_b64: string;
    kdf_params: KdfParamsDTO;
  };
}

export interface PlaintextMessagePayload {
  v: 1;
  type: 'text';
  body: string;
}

export interface EncryptedMessageOutput {
  ciphertext_b64: string;
  nonce_b64: string;
  msg_salt_b64: string;
  key_meta: DmKeyMeta | null;
}

export interface CryptoService {
  generateAuthSaltB64(): string;
  deriveAuthVerifier(password: string, authSaltB64: string): Promise<string>;
  solvePow(seed: string, difficulty: number): Promise<string>;
  generateRecoveryCode(): string;

  createIdentityAndBackup(
    userId: string,
    keyVersion: number,
    recoveryPassphrase: string
  ): Promise<BootstrapCryptoBundle>;

  reencryptKeyBackup(
    identity: LocalIdentityKeys,
    recoveryPassphrase: string
  ): Promise<BootstrapCryptoBundle['backup']>;

  decryptKeyBackup(params: {
    userId: string;
    keyVersion: number;
    recoveryPassphrase: string;
    encryptedBlobB64: string;
    cipherNonceB64: string;
    kdfSaltB64: string;
    kdfParams: KdfParamsDTO;
    expectedSignPubB64?: string;
    expectedDhPubB64?: string;
  }): Promise<LocalIdentityKeys>;

  verifyKeyBundle(bundle: KeyBundleDTO): Promise<boolean>;

  computeSafetyNumber(
    me: { user_id: string; identity_sign_pub_b64: string; identity_dh_pub_b64: string },
    peer: { user_id: string; identity_sign_pub_b64: string; identity_dh_pub_b64: string }
  ): Promise<string>;

  encryptDirectMessage(params: {
    myIdentity: LocalIdentityKeys;
    peerBundle: KeyBundleDTO;
    conversationId: string;
    clientMsgId: string;
    body: string;
  }): Promise<EncryptedMessageOutput>;

  decryptDirectMessage(params: {
    myIdentity: LocalIdentityKeys;
    peerBundle: KeyBundleDTO;
    conversationId: string;
    senderId: string;
    clientMsgId: string;
    keyMeta: DmKeyMeta;
    ciphertextB64: string;
    nonceB64: string;
    msgSaltB64: string;
  }): Promise<PlaintextMessagePayload>;

  createGroupKeyAndEnvelopes(params: {
    myIdentity: LocalIdentityKeys;
    groupId: string;
    epoch: number;
    memberBundles: KeyBundleDTO[];
  }): Promise<{
    groupKeyB64: string;
    envelopes: GroupKeyEnvelopeInput[];
  }>;

  openGroupKeyEnvelope(params: {
    myIdentity: LocalIdentityKeys;
    senderBundle: KeyBundleDTO;
    envelope: GroupKeyEnvelopeDTO;
  }): Promise<string>;

  encryptGroupMessage(params: {
    groupKeyB64: string;
    groupId: string;
    epoch: number;
    senderId: string;
    clientMsgId: string;
    body: string;
  }): Promise<EncryptedMessageOutput>;

  decryptGroupMessage(params: {
    groupKeyB64: string;
    groupId: string;
    epoch: number;
    senderId: string;
    clientMsgId: string;
    ciphertextB64: string;
    nonceB64: string;
    msgSaltB64: string;
  }): Promise<PlaintextMessagePayload>;
}
