import { DEFAULT_DB_NAME, createLocalStorageService } from './indexeddb';
import type { LocalStorageService } from './types';

export const localStorageService: LocalStorageService =
  createLocalStorageService(DEFAULT_DB_NAME);

export { DEFAULT_DB_NAME, createLocalStorageService };
export type {
  CachedGroupKey,
  CachedPlaintextMessage,
  LocalStorageService,
} from './types';
