// @vitest-environment node
import { describe, expect, it } from 'vitest';
import { coreCryptoService } from '../crypto';
import type { KeyBundleDTO, MessageDTO, GroupKeyEnvelopeDTO } from '../api/types';

const procEnv =
  (globalThis as unknown as { process?: { env?: Record<string, string | undefined> } }).process
    ?.env ?? {};
const BASE_URL = procEnv.LIVE_SERVER_URL ?? '';
const ADMIN_USER = procEnv.LIVE_ADMIN_USER ?? 'rootadmin';
const ADMIN_PASS = procEnv.LIVE_ADMIN_PASS ?? 'SuperSecretAdmin123!';

class CookieClient {
  private cookie = '';

  async req<T>(
    method: string,
    path: string,
    body?: unknown
  ): Promise<{ status: number; data?: T; error?: { code: string; message: string } }> {
    const headers: Record<string, string> = {
      'X-Requested-With': 'XMLHttpRequest',
      Origin: BASE_URL,
    };
    if (this.cookie) {
      headers['Cookie'] = this.cookie;
    }
    const init: RequestInit = { method, headers };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }

    const res = await fetch(`${BASE_URL}${path}`, init);
    const setCookie = res.headers.get('set-cookie');
    if (setCookie) {
      const pair = setCookie.split(';')[0];
      if (pair) {
        this.cookie = pair;
      }
    }
    const json = (await res.json()) as {
      data?: T;
      error?: { code: string; message: string };
    };
    return { status: res.status, data: json.data, error: json.error };
  }
}

function solveSvgMathCaptcha(svgDataUrl: string): string {
  const b64 = svgDataUrl.replace(/^data:image\/svg\+xml;base64,/, '');
  const svg = atob(b64);
  const textContent = [...svg.matchAll(/<text[^>]*>([^<]+)<\/text>/g)]
    .map((m) => m[1])
    .join('');
  const cleaned = textContent.replace(/\s+/g, '');
  const match = cleaned.match(/(\d+)([+\-*×])(\d+)/);
  if (!match) {
    throw new Error(`Unable to parse SVG captcha expression from: ${cleaned}`);
  }
  const a = Number(match[1]);
  const op = match[2];
  const b = Number(match[3]);
  if (op === '+') return String(a + b);
  if (op === '-') return String(a - b);
  return String(a * b);
}

describe.skipIf(!BASE_URL)('Live Go Server <-> Frontend Crypto Interop E2E', () => {
  it('verifies embedded SPA, CLI admin login, PoW/SVG register, Ed25519 bootstrap, DM/Group E2EE, read, recall, and super-admin bans', async () => {
    // 1. Embedded SPA + security headers
    const spaRes = await fetch(`${BASE_URL}/`);
    expect(spaRes.status).toBe(200);
    const html = await spaRes.text();
    expect(html).toContain('CipherRoom');
    expect(spaRes.headers.get('x-content-type-options')).toBe('nosniff');
    expect(spaRes.headers.get('content-security-policy')).toContain("worker-src 'self' blob:");

    // 2. CLI init-admin <-> Frontend Argon2id auth_verifier byte-level interop
    const admin = new CookieClient();
    const adminParams = await admin.req<{ auth_salt_b64: string; challenge_required: boolean }>(
      'POST',
      '/api/v1/auth/params',
      { username: ADMIN_USER }
    );
    expect(adminParams.status).toBe(200);
    const adminVerifier = await coreCryptoService.deriveAuthVerifier(
      ADMIN_PASS,
      adminParams.data!.auth_salt_b64
    );
    const adminLogin = await admin.req<{ user: { id: string; system_role: string } }>(
      'POST',
      '/api/v1/auth/login',
      { username: ADMIN_USER, auth_verifier_b64: adminVerifier }
    );
    expect(adminLogin.status).toBe(200);
    expect(adminLogin.data!.user.system_role).toBe('super_admin');

    // Helper: register user with SVG captcha + SHA-256 PoW + Ed25519 key bootstrap
    async function registerAndBootstrap(username: string, password: string, recovery: string) {
      const client = new CookieClient();
      const ch = await client.req<{
        challenge_id: string;
        svg_data_url: string;
        pow_seed: string;
        pow_difficulty: number;
      }>('POST', '/api/v1/auth/challenge', {});
      expect(ch.status).toBe(200);

      const captchaAnswer = solveSvgMathCaptcha(ch.data!.svg_data_url);
      const powNonce = await coreCryptoService.solvePow(ch.data!.pow_seed, ch.data!.pow_difficulty);
      const authSaltB64 = coreCryptoService.generateAuthSaltB64();
      const authVerifierB64 = await coreCryptoService.deriveAuthVerifier(password, authSaltB64);

      const reg = await client.req<{ user: { id: string; username: string } }>(
        'POST',
        '/api/v1/auth/register',
        {
          username,
          display_name: username.toUpperCase(),
          auth_salt_b64: authSaltB64,
          auth_verifier_b64: authVerifierB64,
          challenge_id: ch.data!.challenge_id,
          captcha_answer: captchaAnswer,
          pow_nonce: powNonce,
          website: '',
        }
      );
      expect(reg.status).toBe(201);
      const userId = reg.data!.user.id;

      const boot = await coreCryptoService.createIdentityAndBackup(userId, 1, recovery);
      const putKey = await client.req<{ key_version: number; key_initialized: boolean }>(
        'PUT',
        '/api/v1/keys/bootstrap',
        {
          identity_sign_pub_b64: boot.identity.ik_sign_pub_b64,
          identity_dh_pub_b64: boot.identity.ik_dh_pub_b64,
          dh_pub_signature_b64: boot.identity.dh_pub_signature_b64,
          key_version: 1,
          backup: boot.backup,
        }
      );
      expect(putKey.status).toBe(200);
      expect(putKey.data!.key_initialized).toBe(true);

      return { client, userId, identity: boot.identity, recovery };
    }

    // 3. Register Alice & Bob + verify encrypted cloud backup recovery
    const alice = await registerAndBootstrap('alice_e2e', 'AlicePass123!', 'Alice-Recovery-Secret-2026!');
    const bob = await registerAndBootstrap('bob_e2e', 'BobPass123!', 'Bob-Recovery-Secret-2026!');

    const aliceBackup = await alice.client.req<{
      encrypted_blob_b64: string;
      cipher_nonce_b64: string;
      kdf_salt_b64: string;
      kdf_params: { m: number; t: number; p: number };
      key_version: number;
    }>('GET', '/api/v1/keys/backup');
    expect(aliceBackup.status).toBe(200);

    const recoveredAlice = await coreCryptoService.decryptKeyBackup({
      userId: alice.userId,
      keyVersion: aliceBackup.data!.key_version,
      recoveryPassphrase: alice.recovery,
      encryptedBlobB64: aliceBackup.data!.encrypted_blob_b64,
      cipherNonceB64: aliceBackup.data!.cipher_nonce_b64,
      kdfSaltB64: aliceBackup.data!.kdf_salt_b64,
      kdfParams: aliceBackup.data!.kdf_params,
      expectedSignPubB64: alice.identity.ik_sign_pub_b64,
      expectedDhPubB64: alice.identity.ik_dh_pub_b64,
    });
    expect(recoveredAlice.ik_dh_priv_b64).toBe(alice.identity.ik_dh_priv_b64);

    // 4. Friend flow + safety number + DM E2EE + Read + Recall
    const lookup = await alice.client.req<{ user: { id: string } }>(
      'GET',
      '/api/v1/users/lookup?username=bob_e2e'
    );
    expect(lookup.status).toBe(200);
    expect(lookup.data!.user.id).toBe(bob.userId);

    const reqRes = await alice.client.req<{ request: { id: string } }>(
      'POST',
      '/api/v1/friends/requests',
      { to_user_id: bob.userId, note: 'Hi Bob' }
    );
    expect(reqRes.status).toBe(201);

    const accRes = await bob.client.req<{ conversation_id: string }>(
      'POST',
      `/api/v1/friends/requests/${reqRes.data!.request.id}/respond`,
      { action: 'accept' }
    );
    expect(accRes.status).toBe(200);
    const dmConvId = accRes.data!.conversation_id;

    const bundlesRes = await alice.client.req<{ bundles: KeyBundleDTO[] }>(
      'POST',
      '/api/v1/keys/bundles/batch',
      { user_ids: [alice.userId, bob.userId] }
    );
    expect(bundlesRes.status).toBe(200);
    const aliceBundle = bundlesRes.data!.bundles.find((b) => b.user_id === alice.userId)!;
    const bobBundle = bundlesRes.data!.bundles.find((b) => b.user_id === bob.userId)!;

    expect(await coreCryptoService.verifyKeyBundle(aliceBundle)).toBe(true);
    expect(await coreCryptoService.verifyKeyBundle(bobBundle)).toBe(true);

    const fpA = await coreCryptoService.computeSafetyNumber(aliceBundle, bobBundle);
    const fpB = await coreCryptoService.computeSafetyNumber(bobBundle, aliceBundle);
    expect(fpA).toBe(fpB);

    const dmText = 'Hello 端到端加密聊天 🚀👨‍👩‍👧‍👦🎉';
    const dmClientMsgId = crypto.randomUUID();
    const dmEnc = await coreCryptoService.encryptDirectMessage({
      myIdentity: alice.identity,
      peerBundle: bobBundle,
      conversationId: dmConvId,
      clientMsgId: dmClientMsgId,
      body: dmText,
    });
    const sendDm = await alice.client.req<{ message: MessageDTO }>(
      'POST',
      `/api/v1/conversations/${dmConvId}/messages`,
      {
        client_msg_id: dmClientMsgId,
        msg_type: 'text',
        key_epoch: 0,
        key_meta: dmEnc.key_meta,
        ciphertext_b64: dmEnc.ciphertext_b64,
        nonce_b64: dmEnc.nonce_b64,
        msg_salt_b64: dmEnc.msg_salt_b64,
      }
    );
    expect(sendDm.status).toBe(201);
    const dmMsg = sendDm.data!.message;

    const bobDecrypted = await coreCryptoService.decryptDirectMessage({
      myIdentity: bob.identity,
      peerBundle: aliceBundle,
      conversationId: dmConvId,
      senderId: dmMsg.sender_id,
      clientMsgId: dmMsg.client_msg_id,
      keyMeta: dmMsg.key_meta!,
      ciphertextB64: dmMsg.ciphertext_b64!,
      nonceB64: dmMsg.nonce_b64!,
      msgSaltB64: dmMsg.msg_salt_b64!,
    });
    expect(bobDecrypted.body).toBe(dmText);

    // Mark read & verify
    const readRes = await bob.client.req<{ last_read_seq: number }>(
      'POST',
      `/api/v1/conversations/${dmConvId}/read`,
      { last_read_seq: dmMsg.seq }
    );
    expect(readRes.status).toBe(200);
    expect(readRes.data!.last_read_seq).toBe(dmMsg.seq);

    // Recall within 2 min & verify ciphertext physically nulled
    const recallRes = await alice.client.req<{ status: string }>(
      'POST',
      `/api/v1/conversations/${dmConvId}/messages/${dmMsg.id}/recall`,
      {}
    );
    expect(recallRes.status).toBe(200);
    expect(recallRes.data!.status).toBe('recalled');

    const msgsAfterRecall = await bob.client.req<{ messages: MessageDTO[] }>(
      'GET',
      `/api/v1/conversations/${dmConvId}/messages`
    );
    expect(msgsAfterRecall.data!.messages[0].status).toBe('recalled');
    expect(msgsAfterRecall.data!.messages[0].ciphertext_b64).toBeNull();

    // 5. Group E2EE: create -> epoch=1 rotate -> encrypt/decrypt -> super-admin bans group & user
    const createGrp = await alice.client.req<{ group: { id: string } }>('POST', '/api/v1/groups', {
      name: '核心加密群',
      description: 'Live Interop Test',
      join_policy: 'approval',
      member_ids: [bob.userId],
    });
    expect(createGrp.status).toBe(201);
    const groupId = createGrp.data!.group.id;

    const { groupKeyB64, envelopes } = await coreCryptoService.createGroupKeyAndEnvelopes({
      myIdentity: alice.identity,
      groupId,
      epoch: 1,
      memberBundles: [aliceBundle, bobBundle],
    });
    const rotRes = await alice.client.req<{ key_epoch: number; needs_key_rotation: boolean }>(
      'POST',
      `/api/v1/groups/${groupId}/keys/rotate`,
      { expected_epoch: 0, envelopes }
    );
    expect(rotRes.status).toBe(200);
    expect(rotRes.data!.key_epoch).toBe(1);

    const grpText = '群聊端到端消息 🔐✨';
    const grpClientMsgId = crypto.randomUUID();
    const grpEnc = await coreCryptoService.encryptGroupMessage({
      groupKeyB64,
      groupId,
      epoch: 1,
      senderId: alice.userId,
      clientMsgId: grpClientMsgId,
      body: grpText,
    });
    const sendGrp = await alice.client.req<{ message: MessageDTO }>(
      'POST',
      `/api/v1/conversations/${groupId}/messages`,
      {
        client_msg_id: grpClientMsgId,
        msg_type: 'text',
        key_epoch: 1,
        key_meta: null,
        ciphertext_b64: grpEnc.ciphertext_b64,
        nonce_b64: grpEnc.nonce_b64,
        msg_salt_b64: grpEnc.msg_salt_b64,
      }
    );
    expect(sendGrp.status).toBe(201);

    const bobEnvs = await bob.client.req<{ envelopes: GroupKeyEnvelopeDTO[] }>(
      'GET',
      `/api/v1/groups/${groupId}/keys/envelopes?after_epoch=0`
    );
    expect(bobEnvs.status).toBe(200);
    const bobGroupKey = await coreCryptoService.openGroupKeyEnvelope({
      myIdentity: bob.identity,
      senderBundle: aliceBundle,
      envelope: bobEnvs.data!.envelopes[0],
    });
    const grpMsg = sendGrp.data!.message;
    const bobGrpPlain = await coreCryptoService.decryptGroupMessage({
      groupKeyB64: bobGroupKey,
      groupId,
      epoch: grpMsg.key_epoch,
      senderId: grpMsg.sender_id,
      clientMsgId: grpMsg.client_msg_id,
      ciphertextB64: grpMsg.ciphertext_b64!,
      nonceB64: grpMsg.nonce_b64!,
      msgSaltB64: grpMsg.msg_salt_b64!,
    });
    expect(bobGrpPlain.body).toBe(grpText);

    // SuperAdmin bans group -> sending fails with 403 GROUP_BANNED
    const banGrp = await admin.req('POST', `/api/v1/admin/groups/${groupId}/ban`, {
      reason: 'live test ban group',
    });
    expect(banGrp.status).toBe(200);

    const blockedGrpMsg = await alice.client.req(
      'POST',
      `/api/v1/conversations/${groupId}/messages`,
      {
        client_msg_id: crypto.randomUUID(),
        msg_type: 'text',
        key_epoch: 1,
        key_meta: null,
        ciphertext_b64: grpEnc.ciphertext_b64,
        nonce_b64: grpEnc.nonce_b64,
        msg_salt_b64: grpEnc.msg_salt_b64,
      }
    );
    expect(blockedGrpMsg.status).toBe(403);
    expect(blockedGrpMsg.error?.code).toBe('GROUP_BANNED');

    // SuperAdmin bans Bob -> Bob's active session immediately rejected with 403 USER_BANNED
    const banBob = await admin.req('POST', `/api/v1/admin/users/${bob.userId}/ban`, {
      reason: 'live test ban user',
      duration_minutes: 60,
    });
    expect(banBob.status).toBe(200);

    const bobMe = await bob.client.req('GET', '/api/v1/auth/me');
    expect(bobMe.status).toBe(401); // Session immediately purged on ban

    // Re-login attempt by banned Bob gets 403 USER_BANNED
    const bobParams = await bob.client.req<{ auth_salt_b64: string }>(
      'POST',
      '/api/v1/auth/params',
      { username: 'bob_e2e' }
    );
    const bobVerifier = await coreCryptoService.deriveAuthVerifier(
      'BobPass123!',
      bobParams.data!.auth_salt_b64
    );
    const bobRelogin = await bob.client.req('POST', '/api/v1/auth/login', {
      username: 'bob_e2e',
      auth_verifier_b64: bobVerifier,
    });
    expect(bobRelogin.status).toBe(403);
    expect(bobRelogin.error?.code).toBe('USER_BANNED');
  }, 60000);
});
