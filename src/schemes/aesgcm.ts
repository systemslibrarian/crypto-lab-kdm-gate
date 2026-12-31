/**
 * AES-256-GCM and AES-256-CTR through WebCrypto (SubtleCrypto). The teaching
 * subject of this lab is the envelope and the games around it, so AES itself
 * is the platform's: real, standard and checked against the NIST vectors in
 * the unit tests (SP 800-38D's reference test cases from McGrew–Viega, and
 * SP 800-38A F.5.5), each longer than one block.
 *
 * GCM here: 96-bit nonce, no associated data, 128-bit tag. The output of
 * `gcmSeal` is the ciphertext followed by the 16-byte tag (WebCrypto's layout).
 */
import type { Bytes } from './bytes';

export const NONCE_BYTES = 12;
export const TAG_BYTES = 16;
export const CTR_IV_BYTES = 16;

/** A raw key with its WebCrypto handles, imported once and reused within a game. */
export interface KeyHandle {
  readonly raw: Bytes;
  gcm?: Promise<CryptoKey>;
  ctr?: Promise<CryptoKey>;
}

export function handle(raw: Bytes): KeyHandle {
  if (raw.length !== 32) throw new RangeError('AES-256 needs a 32-byte key');
  return { raw };
}

const gcmKey = (k: KeyHandle): Promise<CryptoKey> =>
  (k.gcm ??= crypto.subtle.importKey('raw', k.raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']));
const ctrKey = (k: KeyHandle): Promise<CryptoKey> =>
  (k.ctr ??= crypto.subtle.importKey('raw', k.raw, { name: 'AES-CTR' }, false, ['encrypt', 'decrypt']));

/** AES-256-GCM: ciphertext ‖ tag. */
export async function gcmSeal(k: KeyHandle, nonce: Bytes, plaintext: Bytes, aad?: Bytes): Promise<Bytes> {
  if (nonce.length !== NONCE_BYTES) throw new RangeError('GCM nonce must be 12 bytes');
  const params: AesGcmParams = { name: 'AES-GCM', iv: nonce, tagLength: 128, ...(aad ? { additionalData: aad } : {}) };
  return new Uint8Array(await crypto.subtle.encrypt(params, await gcmKey(k), plaintext));
}

/** AES-256-GCM open: the plaintext, or null when the tag does not verify. */
export async function gcmOpen(k: KeyHandle, nonce: Bytes, sealed: Bytes, aad?: Bytes): Promise<Bytes | null> {
  if (nonce.length !== NONCE_BYTES || sealed.length < TAG_BYTES) return null;
  const params: AesGcmParams = { name: 'AES-GCM', iv: nonce, tagLength: 128, ...(aad ? { additionalData: aad } : {}) };
  try {
    return new Uint8Array(await crypto.subtle.decrypt(params, await gcmKey(k), sealed));
  } catch {
    return null;
  }
}

/** AES-256-CTR keystream XOR, initial counter block `iv` (16 bytes), the low 64 bits counting. */
export async function ctrXor(k: KeyHandle, iv: Bytes, data: Bytes): Promise<Bytes> {
  if (iv.length !== CTR_IV_BYTES) throw new RangeError('CTR initial counter block must be 16 bytes');
  return new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CTR', counter: iv, length: 64 }, await ctrKey(k), data));
}
