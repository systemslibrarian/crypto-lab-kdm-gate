/**
 * The KDM game (Black, Rogaway and Shrimpton, SAC 2002, §4, Definition 4.1),
 * with one key. The adversary asks for plaintext-construction functions g;
 * in the Real world the oracle returns E_K(g(K)), in the Fake world
 * E_K(0^|g(K)|). Every g must be fixed-length: here every g(K) is 32 bytes.
 *
 * Functions built here: the identity g(K) = K, and constants g(K) = M (which
 * make the KDM oracle an ordinary encryption oracle). Anything else is listed
 * as unsupported and refused — never silently replaced.
 */
import { handle, type KeyHandle } from '../schemes/aesgcm';
import { ascii, equal, KEY_BYTES, MSG_BYTES, toHex, zeros, type Bytes, type RandomBytes } from '../schemes/bytes';
import type { Scheme } from '../schemes/schemes';
import { randomBit } from '../rng';
import type { World } from './indcpa';

export type KdmFunction =
  | { readonly id: 'identity' }
  | { readonly id: 'constant'; readonly m: Bytes }
  | { readonly id: 'affine'; readonly delta: Bytes }
  | { readonly id: 'hash' };

export const KDM_FUNCTIONS: readonly { id: KdmFunction['id']; label: string; supported: boolean }[] = [
  { id: 'identity', label: 'g(K) = K — encrypt the key itself', supported: true },
  { id: 'constant', label: 'g(K) = M — a fixed message (an ordinary encryption)', supported: true },
  { id: 'affine', label: 'g(K) = K ⊕ Δ — an affine function of the key (not built here)', supported: false },
  { id: 'hash', label: 'g(K) = SHA-256(K) — any other function of the key (not built here)', supported: false },
];

export class UnsupportedKdmFunction extends Error {}

export const UNSUPPORTED_TEXT =
  'UNSUPPORTED — this lab builds the identity and constant functions only. Affine functions (K ⊕ Δ) are the next step in the KDM literature and are marked as an extension point; any other function of the key is not built here.';

/** g(K). Fails closed on every function this lab does not build. */
export function plaintextOf(g: KdmFunction, key: Bytes): Bytes {
  switch (g.id) {
    case 'identity':
      return key.slice();
    case 'constant':
      if (g.m.length !== MSG_BYTES) throw new RangeError('a constant function returns a 32-byte message');
      return g.m.slice();
    // [extension] point: affine KDM functions g(K) = K ⊕ Δ (and the Boneh–Halevi–Hamburg–Ostrovsky
    // class of affine functions over the group) would be computed here. Not built: refused below.
    case 'affine':
    case 'hash':
      throw new UnsupportedKdmFunction(UNSUPPORTED_TEXT);
  }
}

export type KdmOracle = (g: KdmFunction) => Promise<Bytes>;

export function kdmOracle(scheme: Scheme, k: KeyHandle, world: World, random: RandomBytes): KdmOracle {
  return async (g) => {
    const m = plaintextOf(g, k.raw); // refuses unsupported functions in both worlds
    return scheme.encrypt(k, world === 'real' ? m : zeros(m.length), random);
  };
}

/**
 * The adversary of exhibit 4. One query, g = identity. Then it tests every
 * 32-byte window w of the reply as a candidate key, using only the public
 * decryption algorithm: w is accepted when D_w(reply) succeeds and returns w
 * itself — what an encryption of the key under the key must do.
 */
export async function readKeyFrom(scheme: Scheme, reply: Bytes): Promise<{ candidate: Bytes; offset: number } | null> {
  for (let at = 0; at + KEY_BYTES <= reply.length; at++) {
    const w = reply.slice(at, at + KEY_BYTES);
    const opened = await scheme.decrypt(handle(w), reply);
    if (opened.ok && equal(opened.m, w)) return { candidate: w, offset: at };
  }
  return null;
}

export interface KdmRecovery {
  readonly scheme: string;
  readonly key: string;
  readonly reply: string;
  readonly offset: number | null;
  readonly candidate: string | null;
  readonly recovered: boolean;
  /** After recovery: a fresh ordinary ciphertext of a secret message, and what the recovered key opens it to. */
  readonly intercepted: { readonly secret: string; readonly c: string; readonly opened: string | null };
}

export const INTERCEPTED_TEXT = 'Board vote moved to Friday, 9am.';

/** The recovery game: Real world, one identity query, the adversary outputs a key, the challenger compares. */
export async function playKdmRecovery(scheme: Scheme, random: RandomBytes, keyOverride?: Bytes): Promise<KdmRecovery> {
  const raw = keyOverride ?? random(KEY_BYTES);
  const k = handle(raw);
  const oracle = kdmOracle(scheme, k, 'real', random);
  const reply = await oracle({ id: 'identity' });
  const found = await readKeyFrom(scheme, reply);
  const candidate = found?.candidate ?? null;
  const recovered = candidate !== null && equal(candidate, raw);
  const secret = ascii(INTERCEPTED_TEXT);
  const c = await scheme.encrypt(k, secret, random);
  const opened = candidate ? await scheme.decrypt(handle(candidate), c) : null;
  return {
    scheme: scheme.id,
    key: toHex(raw),
    reply: toHex(reply),
    offset: found?.offset ?? null,
    candidate: candidate ? toHex(candidate) : null,
    recovered,
    intercepted: { secret: toHex(secret), c: toHex(c), opened: opened?.ok ? toHex(opened.m) : null },
  };
}

export interface KdmDistinguishing {
  readonly games: number;
  readonly wins: number;
  readonly realGames: number;
}

/** The KDM distinguishing game, N times: say Real exactly when some window reads as the key. */
export async function runKdmDistinguish(scheme: Scheme, games: number, random: RandomBytes): Promise<KdmDistinguishing> {
  let wins = 0;
  let realGames = 0;
  for (let i = 0; i < games; i++) {
    const k = handle(random(KEY_BYTES));
    const world: World = randomBit(random) === 1 ? 'real' : 'fake';
    if (world === 'real') realGames++;
    const reply = await kdmOracle(scheme, k, world, random)({ id: 'identity' });
    const said: World = (await readKeyFrom(scheme, reply)) ? 'real' : 'fake';
    if (said === world) wins++;
  }
  return { games, wins, realGames };
}
