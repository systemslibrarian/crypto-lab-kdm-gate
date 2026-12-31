/**
 * The four schemes the games are played against, behind one interface. Each
 * encrypts 32-byte messages under a 32-byte key.
 *
 *   envelope  E′ (separating.ts): 61 bytes, flag ‖ nonce ‖ GCM ‖ tag, or flag ‖ key ‖ zeros.
 *   gcm       AES-256-GCM: nonce (12) ‖ ciphertext (32) ‖ tag (16) = 60 bytes.
 *   ctr       AES-256-CTR: initial counter block (16, random) ‖ ciphertext (32) = 48 bytes. No tag.
 *   xorpad    E_k(m) = m ⊕ k: 32 bytes. Deterministic — a deliberately broken control.
 *
 * `bodyOffset` is where the encrypted message bytes start: public knowledge of
 * the format, which the mauling adversary uses.
 */
import { ctrXor, CTR_IV_BYTES, gcmOpen, gcmSeal, NONCE_BYTES, TAG_BYTES, type KeyHandle } from './aesgcm';
import { concat, KEY_BYTES, MSG_BYTES, xor, type Bytes, type RandomBytes } from './bytes';
import { ENVELOPE_BYTES, envelopeDecrypt, envelopeEncrypt, type Opened } from './separating';

export type SchemeId = 'envelope' | 'gcm' | 'ctr' | 'xorpad';

export interface Scheme {
  readonly id: SchemeId;
  readonly name: string;
  readonly short: string;
  readonly ctBytes: number;
  readonly bodyOffset: number;
  readonly randomized: boolean;
  readonly authenticated: boolean;
  encrypt(k: KeyHandle, m: Bytes, random: RandomBytes): Promise<Bytes>;
  decrypt(k: KeyHandle, c: Bytes): Promise<Opened>;
}

const need32 = (k: KeyHandle, m: Bytes): void => {
  if (k.raw.length !== KEY_BYTES || m.length !== MSG_BYTES) throw new RangeError('keys and messages are 32 bytes');
};

export const ENVELOPE: Scheme = {
  id: 'envelope',
  name: 'E′, the separating envelope (AES-256-GCM inside)',
  short: 'E′ envelope',
  ctBytes: ENVELOPE_BYTES,
  bodyOffset: 1 + NONCE_BYTES,
  randomized: true,
  authenticated: true,
  encrypt: envelopeEncrypt,
  decrypt: envelopeDecrypt,
};

export const GCM: Scheme = {
  id: 'gcm',
  name: 'AES-256-GCM',
  short: 'AES-GCM',
  ctBytes: NONCE_BYTES + MSG_BYTES + TAG_BYTES,
  bodyOffset: NONCE_BYTES,
  randomized: true,
  authenticated: true,
  async encrypt(k, m, random) {
    need32(k, m);
    const nonce = random(NONCE_BYTES);
    return concat(nonce, await gcmSeal(k, nonce, m));
  },
  async decrypt(k, c) {
    if (c.length !== this.ctBytes) return { ok: false, reason: 'length' };
    const m = await gcmOpen(k, c.slice(0, NONCE_BYTES), c.slice(NONCE_BYTES));
    return m ? { ok: true, m, branch: 'gcm' } : { ok: false, reason: 'tag' };
  },
};

export const CTR: Scheme = {
  id: 'ctr',
  name: 'AES-256-CTR (no tag)',
  short: 'AES-CTR',
  ctBytes: CTR_IV_BYTES + MSG_BYTES,
  bodyOffset: CTR_IV_BYTES,
  randomized: true,
  authenticated: false,
  async encrypt(k, m, random) {
    need32(k, m);
    const iv = random(CTR_IV_BYTES);
    return concat(iv, await ctrXor(k, iv, m));
  },
  async decrypt(k, c) {
    if (c.length !== this.ctBytes) return { ok: false, reason: 'length' };
    return { ok: true, m: await ctrXor(k, c.slice(0, CTR_IV_BYTES), c.slice(CTR_IV_BYTES)), branch: 'plain' };
  },
};

export const XORPAD: Scheme = {
  id: 'xorpad',
  name: 'XOR with the key (a reused one-time pad)',
  short: 'XOR pad',
  ctBytes: MSG_BYTES,
  bodyOffset: 0,
  randomized: false,
  authenticated: false,
  async encrypt(k, m) {
    need32(k, m);
    return xor(m, k.raw);
  },
  async decrypt(k, c) {
    if (c.length !== this.ctBytes) return { ok: false, reason: 'length' };
    return { ok: true, m: xor(c, k.raw), branch: 'plain' };
  },
};

export const SCHEMES: Readonly<Record<SchemeId, Scheme>> = { envelope: ENVELOPE, gcm: GCM, ctr: CTR, xorpad: XORPAD };
export const SCHEME_IDS = Object.keys(SCHEMES) as SchemeId[];
