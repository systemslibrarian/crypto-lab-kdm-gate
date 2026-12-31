/**
 * A mauling experiment in the spirit of non-malleability (Dolev, Dwork and
 * Naor; Bellare, Desai, Pointcheval and Rogaway). The challenger draws a key
 * and a uniform 32-byte message m and hands out c* = E_K(m). The adversary,
 * who never learns m, chooses Δ ≠ 0 and must produce c′ ≠ c* whose decryption
 * is m ⊕ Δ: a ciphertext of a RELATED message. It knows the public format, so
 * it XORs Δ into the bytes where the encrypted message sits.
 *
 * Success means D_K(c′) is accepted AND equals m ⊕ Δ. Without seeing c*, a
 * simulator hits m ⊕ Δ for a uniform m with probability 2^-256, so any
 * success rate above that is the adversary using the ciphertext.
 *
 * This is one fixed relation (XOR by Δ), not the full simulation-based
 * definition: a 0% here says this attack failed, not that the scheme is
 * non-malleable.
 */
import { handle } from '../schemes/aesgcm';
import { equal, KEY_BYTES, MSG_BYTES, toHex, xor, type Bytes, type RandomBytes } from '../schemes/bytes';
import type { Scheme } from '../schemes/schemes';

/** XOR Δ into the message bytes of a ciphertext: the adversary's whole attack. */
export function maul(scheme: Scheme, c: Bytes, delta: Bytes): Bytes {
  if (delta.length !== MSG_BYTES) throw new RangeError('Δ is 32 bytes');
  const out = c.slice();
  for (let i = 0; i < MSG_BYTES; i++) out[scheme.bodyOffset + i] ^= delta[i];
  return out;
}

export interface MaulGame {
  readonly scheme: string;
  readonly key: string;
  readonly m: string;
  readonly delta: string;
  readonly c: string;
  readonly mauled: string;
  readonly opened: string | null;
  readonly reason: string | null;
  readonly won: boolean;
}

export async function playMaul(scheme: Scheme, random: RandomBytes, fixed?: { m: Bytes; delta: Bytes }): Promise<MaulGame> {
  const raw = random(KEY_BYTES);
  const k = handle(raw);
  const m = fixed?.m ?? random(MSG_BYTES);
  let delta = fixed?.delta ?? random(MSG_BYTES);
  while (delta.every((b) => b === 0)) delta = random(MSG_BYTES);
  const c = await scheme.encrypt(k, m, random);
  const mauled = maul(scheme, c, delta);
  const opened = await scheme.decrypt(k, mauled);
  const won = !equal(mauled, c) && opened.ok && equal(opened.m, xor(m, delta));
  return {
    scheme: scheme.id,
    key: toHex(raw),
    m: toHex(m),
    delta: toHex(delta),
    c: toHex(c),
    mauled: toHex(mauled),
    opened: opened.ok ? toHex(opened.m) : null,
    reason: opened.ok ? null : opened.reason,
    won,
  };
}

export async function runMaul(scheme: Scheme, games: number, random: RandomBytes): Promise<{ games: number; wins: number; first: MaulGame }> {
  let wins = 0;
  let first: MaulGame | undefined;
  for (let i = 0; i < games; i++) {
    const g = await playMaul(scheme, random);
    first ??= g;
    if (g.won) wins++;
  }
  return { games, wins, first: first! };
}
