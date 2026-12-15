export const MAX_MESSAGE_CODEPOINTS = 4000;
export const MAX_CIPHERTEXT_BYTES = 24576;

export interface MessageValidationResult {
  ok: boolean;
  valid: boolean;
  trimmed: string;
  codePoints: number;
  error?: string;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });

const BASE64_ALPHABET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

const BASE64_LOOKUP = (() => {
  const table = new Int16Array(128).fill(-1);
  for (let i = 0; i < BASE64_ALPHABET.length; i++) {
    table[BASE64_ALPHABET.charCodeAt(i)] = i;
  }
  return table;
})();

/**
 * Copies bytes into a fresh Uint8Array backed by a standard ArrayBuffer,
 * satisfying TypeScript 5.7 strict BufferSource and avoiding subarray offset pitfalls.
 */
export function toBufferSource(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  copy.set(bytes);
  return copy;
}

/**
 * Standard RFC 4648 Base64 encoding (with '=' padding).
 * Pure table-based implementation: works identically in browsers, Web Workers,
 * Node, and jsdom with no call-stack overflow on large buffers.
 */
export function toBase64(bytes: Uint8Array): string {
  const len = bytes.byteLength;
  if (len === 0) {
    return '';
  }

  const outLen = Math.ceil(len / 3) * 4;
  const chars = new Array<string>(outLen);
  let outIdx = 0;
  let i = 0;

  for (; i + 2 < len; i += 3) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    chars[outIdx++] = BASE64_ALPHABET[(n >>> 18) & 63];
    chars[outIdx++] = BASE64_ALPHABET[(n >>> 12) & 63];
    chars[outIdx++] = BASE64_ALPHABET[(n >>> 6) & 63];
    chars[outIdx++] = BASE64_ALPHABET[n & 63];
  }

  const remaining = len - i;
  if (remaining === 1) {
    const n = bytes[i] << 16;
    chars[outIdx++] = BASE64_ALPHABET[(n >>> 18) & 63];
    chars[outIdx++] = BASE64_ALPHABET[(n >>> 12) & 63];
    chars[outIdx++] = '=';
    chars[outIdx++] = '=';
  } else if (remaining === 2) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
    chars[outIdx++] = BASE64_ALPHABET[(n >>> 18) & 63];
    chars[outIdx++] = BASE64_ALPHABET[(n >>> 12) & 63];
    chars[outIdx++] = BASE64_ALPHABET[(n >>> 6) & 63];
    chars[outIdx++] = '=';
  }

  return chars.join('');
}

/**
 * Standard RFC 4648 Base64 decoding (with strict validation).
 */
export function fromBase64(b64: string): Uint8Array<ArrayBuffer> {
  if (typeof b64 !== 'string') {
    throw new Error('Base64 input must be a string');
  }
  const len = b64.length;
  if (len === 0) {
    return new Uint8Array(new ArrayBuffer(0));
  }
  if (len % 4 !== 0) {
    throw new Error('Invalid Base64 string length');
  }

  let padLen = 0;
  if (b64.charCodeAt(len - 1) === 61 /* '=' */) {
    padLen++;
    if (b64.charCodeAt(len - 2) === 61 /* '=' */) {
      padLen++;
    }
  }

  const byteLen = (len / 4) * 3 - padLen;
  const out = new Uint8Array(new ArrayBuffer(byteLen));
  let outIdx = 0;

  const fullGroupsEnd = padLen > 0 ? len - 4 : len;
  for (let i = 0; i < fullGroupsEnd; i += 4) {
    const c0 = decodeBase64Char(b64, i);
    const c1 = decodeBase64Char(b64, i + 1);
    const c2 = decodeBase64Char(b64, i + 2);
    const c3 = decodeBase64Char(b64, i + 3);
    const n = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    out[outIdx++] = (n >>> 16) & 0xff;
    out[outIdx++] = (n >>> 8) & 0xff;
    out[outIdx++] = n & 0xff;
  }

  if (padLen === 1) {
    const i = len - 4;
    const c0 = decodeBase64Char(b64, i);
    const c1 = decodeBase64Char(b64, i + 1);
    const c2 = decodeBase64Char(b64, i + 2);
    if ((c2 & 0x03) !== 0) {
      throw new Error('Invalid Base64 padding bits');
    }
    const n = (c0 << 18) | (c1 << 12) | (c2 << 6);
    out[outIdx++] = (n >>> 16) & 0xff;
    out[outIdx++] = (n >>> 8) & 0xff;
  } else if (padLen === 2) {
    const i = len - 4;
    const c0 = decodeBase64Char(b64, i);
    const c1 = decodeBase64Char(b64, i + 1);
    if ((c1 & 0x0f) !== 0) {
      throw new Error('Invalid Base64 padding bits');
    }
    const n = (c0 << 18) | (c1 << 12);
    out[outIdx++] = (n >>> 16) & 0xff;
  }

  return out;
}

function decodeBase64Char(str: string, index: number): number {
  const code = str.charCodeAt(index);
  if (code >= 128) {
    throw new Error('Invalid Base64 character');
  }
  const val = BASE64_LOOKUP[code];
  if (val < 0) {
    throw new Error('Invalid Base64 character');
  }
  return val;
}

export function utf8ToBytes(str: string): Uint8Array<ArrayBuffer> {
  return toBufferSource(textEncoder.encode(str));
}

export function bytesToUtf8(bytes: Uint8Array): string {
  return textDecoder.decode(bytes);
}

export function concatBytes(...parts: readonly Uint8Array[]): Uint8Array<ArrayBuffer> {
  let total = 0;
  for (const part of parts) {
    total += part.byteLength;
  }
  const out = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

export function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  if (!Number.isInteger(length) || length < 0) {
    throw new Error('Random byte length must be a non-negative integer');
  }
  const out = new Uint8Array(new ArrayBuffer(length));
  if (length === 0) {
    return out;
  }
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj || typeof cryptoObj.getRandomValues !== 'function') {
    throw new Error('Web Crypto CSPRNG (crypto.getRandomValues) is unavailable');
  }
  // crypto.getRandomValues quota is 65536 bytes per call
  const maxChunk = 65536;
  for (let offset = 0; offset < length; offset += maxChunk) {
    const end = Math.min(offset + maxChunk, length);
    cryptoObj.getRandomValues(out.subarray(offset, end));
  }
  return out;
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * Counts Unicode code points (properly pairing UTF-16 surrogate pairs such as Emoji).
 */
export function countUnicodeCodePoints(text: string): number {
  let count = 0;
  for (const _cp of text) {
    count++;
  }
  return count;
}

/**
 * Validates message text body according to api-contract.md §2.6:
 * - Non-empty after trimming leading/trailing whitespace
 * - At most MAX_MESSAGE_CODEPOINTS (4000) Unicode code points
 */
export function validateMessageBody(body: string): MessageValidationResult {
  if (typeof body !== 'string') {
    return {
      ok: false,
      valid: false,
      trimmed: '',
      codePoints: 0,
      error: '消息正文必须为文本字符串',
    };
  }
  const trimmed = body.trim();
  const codePoints = countUnicodeCodePoints(trimmed);
  if (trimmed.length === 0) {
    return {
      ok: false,
      valid: false,
      trimmed: '',
      codePoints: 0,
      error: '消息内容不能为空',
    };
  }
  if (codePoints > MAX_MESSAGE_CODEPOINTS) {
    return {
      ok: false,
      valid: false,
      trimmed,
      codePoints,
      error: `消息长度超出上限（最多 ${MAX_MESSAGE_CODEPOINTS} 个字符）`,
    };
  }
  return {
    ok: true,
    valid: true,
    trimmed,
    codePoints,
  };
}
