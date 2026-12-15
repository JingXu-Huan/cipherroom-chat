import { coreCryptoService } from './core';
import type { CryptoService } from './types';

export type CryptoWorkerRequest =
  | {
      id: number;
      method: 'deriveAuthVerifier';
      args: Parameters<CryptoService['deriveAuthVerifier']>;
    }
  | {
      id: number;
      method: 'solvePow';
      args: Parameters<CryptoService['solvePow']>;
    }
  | {
      id: number;
      method: 'createIdentityAndBackup';
      args: Parameters<CryptoService['createIdentityAndBackup']>;
    }
  | {
      id: number;
      method: 'reencryptKeyBackup';
      args: Parameters<CryptoService['reencryptKeyBackup']>;
    }
  | {
      id: number;
      method: 'decryptKeyBackup';
      args: Parameters<CryptoService['decryptKeyBackup']>;
    }
  | {
      id: number;
      method: 'verifyKeyBundle';
      args: Parameters<CryptoService['verifyKeyBundle']>;
    }
  | {
      id: number;
      method: 'computeSafetyNumber';
      args: Parameters<CryptoService['computeSafetyNumber']>;
    }
  | {
      id: number;
      method: 'encryptDirectMessage';
      args: Parameters<CryptoService['encryptDirectMessage']>;
    }
  | {
      id: number;
      method: 'decryptDirectMessage';
      args: Parameters<CryptoService['decryptDirectMessage']>;
    }
  | {
      id: number;
      method: 'createGroupKeyAndEnvelopes';
      args: Parameters<CryptoService['createGroupKeyAndEnvelopes']>;
    }
  | {
      id: number;
      method: 'openGroupKeyEnvelope';
      args: Parameters<CryptoService['openGroupKeyEnvelope']>;
    }
  | {
      id: number;
      method: 'encryptGroupMessage';
      args: Parameters<CryptoService['encryptGroupMessage']>;
    }
  | {
      id: number;
      method: 'decryptGroupMessage';
      args: Parameters<CryptoService['decryptGroupMessage']>;
    };

export type CryptoWorkerResponse =
  | {
      id: number;
      ok: true;
      result: unknown;
    }
  | {
      id: number;
      ok: false;
      error: string;
    };

export async function dispatchCryptoRequest(req: CryptoWorkerRequest): Promise<unknown> {
  switch (req.method) {
    case 'deriveAuthVerifier':
      return coreCryptoService.deriveAuthVerifier(...req.args);
    case 'solvePow':
      return coreCryptoService.solvePow(...req.args);
    case 'createIdentityAndBackup':
      return coreCryptoService.createIdentityAndBackup(...req.args);
    case 'reencryptKeyBackup':
      return coreCryptoService.reencryptKeyBackup(...req.args);
    case 'decryptKeyBackup':
      return coreCryptoService.decryptKeyBackup(...req.args);
    case 'verifyKeyBundle':
      return coreCryptoService.verifyKeyBundle(...req.args);
    case 'computeSafetyNumber':
      return coreCryptoService.computeSafetyNumber(...req.args);
    case 'encryptDirectMessage':
      return coreCryptoService.encryptDirectMessage(...req.args);
    case 'decryptDirectMessage':
      return coreCryptoService.decryptDirectMessage(...req.args);
    case 'createGroupKeyAndEnvelopes':
      return coreCryptoService.createGroupKeyAndEnvelopes(...req.args);
    case 'openGroupKeyEnvelope':
      return coreCryptoService.openGroupKeyEnvelope(...req.args);
    case 'encryptGroupMessage':
      return coreCryptoService.encryptGroupMessage(...req.args);
    case 'decryptGroupMessage':
      return coreCryptoService.decryptGroupMessage(...req.args);
  }
}

interface CryptoWorkerGlobalScope {
  addEventListener(
    type: 'message',
    listener: (event: MessageEvent<CryptoWorkerRequest>) => void
  ): void;
  postMessage(message: CryptoWorkerResponse): void;
}

const isWorkerContext =
  typeof globalThis.document === 'undefined' &&
  typeof globalThis.postMessage === 'function' &&
  typeof globalThis.addEventListener === 'function';

if (isWorkerContext) {
  const workerSelf = globalThis as unknown as CryptoWorkerGlobalScope;
  workerSelf.addEventListener('message', (event: MessageEvent<CryptoWorkerRequest>) => {
    const req = event.data;
    if (!req || typeof req.id !== 'number' || typeof req.method !== 'string') {
      return;
    }
    void dispatchCryptoRequest(req).then(
      (result) => {
        workerSelf.postMessage({ id: req.id, ok: true, result });
      },
      (err: unknown) => {
        const message = err instanceof Error ? err.message : String(err);
        workerSelf.postMessage({ id: req.id, ok: false, error: message });
      }
    );
  });
}
