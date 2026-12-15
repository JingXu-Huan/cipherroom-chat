import { coreCryptoService } from './core';
import {
  MAX_CIPHERTEXT_BYTES,
  MAX_MESSAGE_CODEPOINTS,
  countUnicodeCodePoints,
  validateMessageBody,
  type MessageValidationResult,
} from './encoding';
import type { CryptoService } from './types';
import type { CryptoWorkerRequest, CryptoWorkerResponse } from './worker';

interface PendingCall {
  resolve: (value: unknown) => void;
  reject: (reason: Error) => void;
  fallback: () => Promise<unknown>;
}

function createWorkerCryptoService(): CryptoService {
  let worker: Worker | null = null;
  let workerUnavailable = typeof Worker === 'undefined';
  let nextRequestId = 1;
  const pending = new Map<number, PendingCall>();

  function handleWorkerFailure(): void {
    workerUnavailable = true;
    if (worker) {
      try {
        worker.terminate();
      } catch {
        // ignore termination errors
      }
      worker = null;
    }
    const inflight = Array.from(pending.values());
    pending.clear();
    for (const entry of inflight) {
      entry.fallback().then(
        (res) => entry.resolve(res),
        (err: unknown) => entry.reject(err instanceof Error ? err : new Error(String(err)))
      );
    }
  }

  function ensureWorker(): Worker | null {
    if (workerUnavailable) {
      return null;
    }
    if (worker) {
      return worker;
    }
    try {
      const instance = new Worker(new URL('./worker.ts', import.meta.url), {
        type: 'module',
      });
      instance.onmessage = (event: MessageEvent<CryptoWorkerResponse>) => {
        const resp = event.data;
        if (!resp || typeof resp.id !== 'number') {
          return;
        }
        const entry = pending.get(resp.id);
        if (!entry) {
          return;
        }
        pending.delete(resp.id);
        if (resp.ok) {
          entry.resolve(resp.result);
        } else {
          entry.reject(new Error(resp.error));
        }
      };
      instance.onerror = () => {
        handleWorkerFailure();
      };
      worker = instance;
      return worker;
    } catch {
      workerUnavailable = true;
      return null;
    }
  }

  function callWorker<T>(
    buildRequest: (id: number) => CryptoWorkerRequest,
    fallback: () => Promise<T>
  ): Promise<T> {
    const activeWorker = ensureWorker();
    if (!activeWorker) {
      return fallback();
    }
    const id = nextRequestId++;
    return new Promise<T>((resolve, reject) => {
      pending.set(id, {
        resolve: resolve as (value: unknown) => void,
        reject,
        fallback,
      });
      try {
        activeWorker.postMessage(buildRequest(id));
      } catch {
        pending.delete(id);
        handleWorkerFailure();
        fallback().then(resolve, reject);
      }
    });
  }

  return {
    generateAuthSaltB64(): string {
      return coreCryptoService.generateAuthSaltB64();
    },

    generateRecoveryCode(): string {
      return coreCryptoService.generateRecoveryCode();
    },

    deriveAuthVerifier(password, authSaltB64) {
      return callWorker(
        (id) => ({ id, method: 'deriveAuthVerifier', args: [password, authSaltB64] }),
        () => coreCryptoService.deriveAuthVerifier(password, authSaltB64)
      );
    },

    solvePow(seed, difficulty) {
      return callWorker(
        (id) => ({ id, method: 'solvePow', args: [seed, difficulty] }),
        () => coreCryptoService.solvePow(seed, difficulty)
      );
    },

    createIdentityAndBackup(userId, keyVersion, recoveryPassphrase) {
      return callWorker(
        (id) => ({
          id,
          method: 'createIdentityAndBackup',
          args: [userId, keyVersion, recoveryPassphrase],
        }),
        () => coreCryptoService.createIdentityAndBackup(userId, keyVersion, recoveryPassphrase)
      );
    },

    reencryptKeyBackup(identity, recoveryPassphrase) {
      return callWorker(
        (id) => ({
          id,
          method: 'reencryptKeyBackup',
          args: [identity, recoveryPassphrase],
        }),
        () => coreCryptoService.reencryptKeyBackup(identity, recoveryPassphrase)
      );
    },

    decryptKeyBackup(params) {
      return callWorker(
        (id) => ({ id, method: 'decryptKeyBackup', args: [params] }),
        () => coreCryptoService.decryptKeyBackup(params)
      );
    },

    verifyKeyBundle(bundle) {
      return callWorker(
        (id) => ({ id, method: 'verifyKeyBundle', args: [bundle] }),
        () => coreCryptoService.verifyKeyBundle(bundle)
      );
    },

    computeSafetyNumber(me, peer) {
      return callWorker(
        (id) => ({ id, method: 'computeSafetyNumber', args: [me, peer] }),
        () => coreCryptoService.computeSafetyNumber(me, peer)
      );
    },

    encryptDirectMessage(params) {
      return callWorker(
        (id) => ({ id, method: 'encryptDirectMessage', args: [params] }),
        () => coreCryptoService.encryptDirectMessage(params)
      );
    },

    decryptDirectMessage(params) {
      return callWorker(
        (id) => ({ id, method: 'decryptDirectMessage', args: [params] }),
        () => coreCryptoService.decryptDirectMessage(params)
      );
    },

    createGroupKeyAndEnvelopes(params) {
      return callWorker(
        (id) => ({ id, method: 'createGroupKeyAndEnvelopes', args: [params] }),
        () => coreCryptoService.createGroupKeyAndEnvelopes(params)
      );
    },

    openGroupKeyEnvelope(params) {
      return callWorker(
        (id) => ({ id, method: 'openGroupKeyEnvelope', args: [params] }),
        () => coreCryptoService.openGroupKeyEnvelope(params)
      );
    },

    encryptGroupMessage(params) {
      return callWorker(
        (id) => ({ id, method: 'encryptGroupMessage', args: [params] }),
        () => coreCryptoService.encryptGroupMessage(params)
      );
    },

    decryptGroupMessage(params) {
      return callWorker(
        (id) => ({ id, method: 'decryptGroupMessage', args: [params] }),
        () => coreCryptoService.decryptGroupMessage(params)
      );
    },
  };
}

export const cryptoService: CryptoService = createWorkerCryptoService();

export {
  coreCryptoService,
  validateMessageBody,
  countUnicodeCodePoints,
  MAX_MESSAGE_CODEPOINTS,
  MAX_CIPHERTEXT_BYTES,
};

export type { MessageValidationResult };
export type {
  BootstrapCryptoBundle,
  CryptoService,
  EncryptedMessageOutput,
  LocalIdentityKeys,
  PlaintextMessagePayload,
} from './types';
