/**
 * Forgery without the key (review of 2026-12-31, K2) — the ciphertext-integrity
 * column of exhibit 05's table. The forger knows only the public format: it never
 * sees a key or a ciphertext. It writes a ciphertext of the scheme's length and the
 * receiver decrypts it under a fresh random key. Success: the receiver ACCEPTS it.
 *
 *   E′:      0x01 ‖ any 32 bytes ‖ 0x00 × 28 — the tag-free key branch; always accepted.
 *   others:  uniformly random bytes of the scheme's length. AES-GCM accepts them only if
 *            a random 128-bit tag verifies (2⁻¹²⁸); AES-CTR and the XOR pad have no tag.
 *
 * One forging strategy per scheme, not the INT-CTXT definition in full: a 0 here says this
 * forger failed, not that the scheme has ciphertext integrity.
 */
import { handle } from '../schemes/aesgcm';
import { concat, KEY_BYTES, zeros, toHex, type Bytes, type RandomBytes } from '../schemes/bytes';
import { FLAG_KEY, KEY_PAD_BYTES } from '../schemes/separating';
import type { Scheme } from '../schemes/schemes';

/** The forger's ciphertext: built from the format alone, with no key. */
export function forgeryOf(scheme: Scheme, random: RandomBytes): Bytes {
  if (scheme.id === 'envelope') return concat(Uint8Array.of(FLAG_KEY), random(KEY_BYTES), zeros(KEY_PAD_BYTES));
  return random(scheme.ctBytes);
}

export interface ForgeGame {
  readonly scheme: string;
  readonly forged: string;
  readonly accepted: boolean;
  readonly branch: string | null;
}

export async function playForge(scheme: Scheme, random: RandomBytes): Promise<ForgeGame> {
  const k = handle(random(KEY_BYTES));
  const c = forgeryOf(scheme, random);
  const opened = await scheme.decrypt(k, c);
  return { scheme: scheme.id, forged: toHex(c), accepted: opened.ok, branch: opened.ok ? opened.branch : null };
}

export async function runForge(scheme: Scheme, games: number, random: RandomBytes): Promise<{ games: number; accepted: number }> {
  let accepted = 0;
  for (let i = 0; i < games; i++) if ((await playForge(scheme, random)).accepted) accepted++;
  return { games, accepted };
}
