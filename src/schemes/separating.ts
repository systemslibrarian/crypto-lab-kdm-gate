/**
 * E′ — the separating envelope (Black, Rogaway and Shrimpton, SAC 2002, §2,
 * made fixed-length as the brief specifies).
 *
 * Keys and messages are 32 bytes. Every ciphertext is 61 bytes:
 *
 *   m ≠ k:  0x00 ‖ nonce (12) ‖ AES-256-GCM_k(nonce, m) (32) ‖ tag (16)
 *   m = k:  0x01 ‖ k (32) ‖ 0x00 × 28
 *
 * Decryption: flag 0x01 → bytes 1–32 (the 28 padding bytes must be zero —
 * this lab parses strictly); flag 0x00 → GCM-decrypt; any other flag or any
 * other length → reject.
 *
 * The second branch is deliberately, visibly broken and artificial: this is
 * how a separation is built. It never fires unless the message IS the key,
 * which an adversary in the chosen-plaintext game can only arrange by
 * guessing a 256-bit key.
 */
import { gcmOpen, gcmSeal, NONCE_BYTES, TAG_BYTES, type KeyHandle } from './aesgcm';
import { concat, equal, KEY_BYTES, MSG_BYTES, zeros, type Bytes, type RandomBytes } from './bytes';

export const FLAG_GCM = 0x00;
export const FLAG_KEY = 0x01;
export const ENVELOPE_BYTES = 1 + NONCE_BYTES + MSG_BYTES + TAG_BYTES; // 61
export const KEY_PAD_BYTES = ENVELOPE_BYTES - 1 - KEY_BYTES; // 28

export type Rejection = 'length' | 'flag' | 'padding' | 'tag';
export type Opened =
  | { readonly ok: true; readonly m: Bytes; readonly branch: 'gcm' | 'key' | 'plain' }
  | { readonly ok: false; readonly reason: Rejection };

export const REJECTION_TEXT: Readonly<Record<Rejection, string>> = {
  length: `REJECTED — an envelope is exactly ${ENVELOPE_BYTES} bytes.`,
  flag: 'REJECTED — the first byte must be 00 (encrypted) or 01 (the key branch).',
  padding: `REJECTED — after the key, the ${KEY_PAD_BYTES} padding bytes must all be 00.`,
  tag: 'REJECTED — the AES-GCM tag does not verify: this ciphertext was not made with this key, or was changed.',
};

function checkInputs(k: KeyHandle, m: Bytes): void {
  if (k.raw.length !== KEY_BYTES) throw new RangeError('E′ keys are 32 bytes');
  if (m.length !== MSG_BYTES) throw new RangeError('E′ messages are 32 bytes');
}

/** E′_k(m). The nonce comes from `random` (12 bytes per call), so encryption is randomized. */
export async function envelopeEncrypt(k: KeyHandle, m: Bytes, random: RandomBytes): Promise<Bytes> {
  checkInputs(k, m);
  if (equal(m, k.raw)) return concat(Uint8Array.of(FLAG_KEY), k.raw, zeros(KEY_PAD_BYTES));
  const nonce = random(NONCE_BYTES);
  return concat(Uint8Array.of(FLAG_GCM), nonce, await gcmSeal(k, nonce, m));
}

/** D′_k(c): fails closed on every malformed input, naming why. */
export async function envelopeDecrypt(k: KeyHandle, c: Bytes): Promise<Opened> {
  if (c.length !== ENVELOPE_BYTES) return { ok: false, reason: 'length' };
  const flag = c[0];
  if (flag === FLAG_KEY) {
    if (c.subarray(1 + KEY_BYTES).some((b) => b !== 0)) return { ok: false, reason: 'padding' };
    return { ok: true, m: c.slice(1, 1 + KEY_BYTES), branch: 'key' };
  }
  if (flag !== FLAG_GCM) return { ok: false, reason: 'flag' };
  const m = await gcmOpen(k, c.slice(1, 1 + NONCE_BYTES), c.slice(1 + NONCE_BYTES));
  return m ? { ok: true, m, branch: 'gcm' } : { ok: false, reason: 'tag' };
}

/** The byte map of an envelope, for the page: [label, from, to) segments in order. */
export function envelopeSegments(c: Bytes): { label: string; from: number; to: number }[] {
  if (c.length !== ENVELOPE_BYTES) return [{ label: 'not an envelope', from: 0, to: c.length }];
  if (c[0] === FLAG_KEY) {
    return [
      { label: 'flag 01: the key branch', from: 0, to: 1 },
      { label: 'the key itself, in clear', from: 1, to: 1 + KEY_BYTES },
      { label: 'padding: 28 zero bytes', from: 1 + KEY_BYTES, to: ENVELOPE_BYTES },
    ];
  }
  return [
    { label: 'flag 00: encrypted', from: 0, to: 1 },
    { label: 'nonce (12 bytes, random)', from: 1, to: 1 + NONCE_BYTES },
    { label: 'AES-256-GCM ciphertext (32 bytes)', from: 1 + NONCE_BYTES, to: 1 + NONCE_BYTES + MSG_BYTES },
    { label: 'GCM tag (16 bytes)', from: 1 + NONCE_BYTES + MSG_BYTES, to: ENVELOPE_BYTES },
  ];
}
