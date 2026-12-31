/**
 * The IND-CPA game, as Black, Rogaway and Shrimpton (SAC 2002, §3) state it:
 * real-or-zero. The challenger draws a key K and a hidden world. In the Real
 * world the adversary's encryption oracle returns E_K(M) for each M it asks;
 * in the Fake world it returns E_K(0^|M|). The adversary outputs 1 for "Real".
 *
 *   advantage = Pr[A says 1 | Real] − Pr[A says 1 | Fake] = 2·Pr[A is right] − 1
 *
 * when the world is a fair coin. The definition puts NO restriction on which
 * messages the adversary may ask for — including K itself. Nothing in the
 * game stops M = K; what stops it is that the adversary does not know K.
 */
import { handle, type KeyHandle } from '../schemes/aesgcm';
import { equal, KEY_BYTES, MSG_BYTES, toHex, zeros, type Bytes, type RandomBytes } from '../schemes/bytes';
import { FLAG_KEY } from '../schemes/separating';
import type { Scheme } from '../schemes/schemes';
import { ALARM_TAIL, fairCoinTail, FEW_GAMES, randomBit, wilson } from '../rng';

export type World = 'real' | 'fake';
export type EncryptionOracle = (m: Bytes) => Promise<Bytes>;

export interface CpaAdversary {
  readonly id: string;
  readonly name: string;
  /** Outputs 1 for "Real", 0 for "Fake". */
  play(oracle: EncryptionOracle, random: RandomBytes): Promise<0 | 1>;
}

/** A random 32-byte message that is not all zeros. */
function randomMessage(random: RandomBytes): Bytes {
  for (;;) {
    const m = random(MSG_BYTES);
    if (m.some((b) => b !== 0)) return m;
  }
}

export const ADVERSARIES: readonly CpaAdversary[] = [
  {
    id: 'coin',
    name: 'Coin flip: ask one encryption, ignore it, guess',
    async play(oracle, random) {
      await oracle(randomMessage(random));
      return randomBit(random);
    },
  },
  {
    id: 'repeat',
    name: 'Repeat test: ask for M and for 0…0; say Real if the two ciphertexts differ',
    async play(oracle, random) {
      // In the Fake world both answers encrypt 0…0. A deterministic scheme then returns the same bytes twice.
      const a = await oracle(randomMessage(random));
      const b = await oracle(zeros(MSG_BYTES));
      return equal(a, b) ? 0 : 1;
    },
  },
  {
    id: 'keyguess',
    name: 'Key guess: ask for a random 32-byte guess G; say Real if the reply carries flag 01',
    async play(oracle, random) {
      // Wins outright only if G = K, which a uniform guess hits with probability 2^-256.
      const c = await oracle(random(KEY_BYTES));
      return c.length === 61 && c[0] === FLAG_KEY ? 1 : 0;
    },
  },
];

/** NOT an adversary the game allows a real attacker to be: it is handed K. Used to show the game has no M ≠ K rule. */
export const toldKeyAdversary = (key: Bytes): CpaAdversary => ({
  id: 'told-key',
  name: 'Told the key (not a real adversary)',
  async play(oracle) {
    const c = await oracle(key);
    return c.length === 61 && c[0] === FLAG_KEY ? 1 : 0;
  },
});

export interface CpaQuery {
  readonly m: string;
  readonly c: string;
}

/** The challenger's own checks on every reply it gave (not the adversary's view). */
export interface ReplyChecks {
  replies: number;
  roundTrips: number;
  rightLength: number;
  tagVerified: number;
  keyBranch: number;
}

export interface CpaGame {
  readonly world: World;
  readonly guess: 0 | 1;
  readonly won: boolean;
  readonly key: string;
  readonly queries: CpaQuery[];
}

/** One game against the real scheme: fresh key, fresh hidden world. */
export async function playCpa(scheme: Scheme, adversary: CpaAdversary, random: RandomBytes, checks?: ReplyChecks, key?: Bytes): Promise<CpaGame> {
  const raw = key ?? random(KEY_BYTES);
  const k: KeyHandle = handle(raw);
  const world: World = randomBit(random) === 1 ? 'real' : 'fake';
  const queries: CpaQuery[] = [];
  const oracle: EncryptionOracle = async (m) => {
    if (!(m instanceof Uint8Array) || m.length !== MSG_BYTES) throw new RangeError('the oracle encrypts 32-byte messages');
    const plain = world === 'real' ? m.slice() : zeros(m.length);
    const c = await scheme.encrypt(k, plain, random);
    if (checks) {
      // The challenger decrypts its own reply: correctness, length and (for GCM inside) the tag.
      const opened = await scheme.decrypt(k, c);
      checks.replies++;
      if (opened.ok && equal(opened.m, plain)) checks.roundTrips++;
      if (c.length === scheme.ctBytes) checks.rightLength++;
      if (opened.ok && opened.branch === 'gcm') checks.tagVerified++;
      if (opened.ok && opened.branch === 'key') checks.keyBranch++;
    }
    queries.push({ m: toHex(m), c: toHex(c) });
    return c;
  };
  const guess = await adversary.play(oracle, random);
  return { world, guess, won: (guess === 1) === (world === 'real'), key: toHex(raw), queries };
}

export interface CpaRun {
  readonly scheme: string;
  readonly adversary: string;
  readonly requested: number;
  readonly games: number;
  readonly wins: number;
  readonly realGames: number;
  readonly saidRealInReal: number;
  readonly saidRealInFake: number;
  readonly completed: boolean;
  readonly checks: ReplyChecks;
  readonly first?: CpaGame;
}

export async function runCpa(opts: {
  scheme: Scheme;
  adversary: CpaAdversary;
  games: number;
  random: RandomBytes;
  shouldStop?: () => boolean;
  onProgress?: (done: number) => void;
}): Promise<CpaRun> {
  const checks: ReplyChecks = { replies: 0, roundTrips: 0, rightLength: 0, tagVerified: 0, keyBranch: 0 };
  let wins = 0;
  let realGames = 0;
  let saidRealInReal = 0;
  let saidRealInFake = 0;
  let first: CpaGame | undefined;
  let games = 0;
  for (; games < opts.games; games++) {
    if (opts.shouldStop?.()) break;
    const g = await playCpa(opts.scheme, opts.adversary, opts.random, checks);
    first ??= g;
    if (g.won) wins++;
    if (g.world === 'real') {
      realGames++;
      if (g.guess === 1) saidRealInReal++;
    } else if (g.guess === 1) saidRealInFake++;
    if (games % 50 === 49) opts.onProgress?.(games + 1);
  }
  return {
    scheme: opts.scheme.id,
    adversary: opts.adversary.id,
    requested: opts.games,
    games,
    wins,
    realGames,
    saidRealInReal,
    saidRealInFake,
    completed: games === opts.games,
    checks,
    first,
  };
}

export interface CpaSummary {
  readonly rate: number;
  /**
   * Review K3: the advantage as BRS define it, Pr[says Real | Real] − Pr[says Real | Fake],
   * estimated from this run's own counts (null when one world never came up). Signed: an
   * adversary that is reliably WRONG has a large negative value. Many texts report its
   * absolute value instead. `advantage` = 2·rate − 1 equals it only in expectation.
   */
  readonly difference: number | null;
  readonly interval: { lo: number; hi: number };
  readonly advantage: number;
  readonly advantageInterval: { lo: number; hi: number };
  readonly tail: number;
  readonly found: boolean;
  readonly fewGames: boolean;
}

/** What the page reports: win rate with its Wilson 95% interval, advantage = 2·rate − 1, and the alarm rule. */
export function summarize(run: Pick<CpaRun, 'games' | 'wins'> & Partial<Pick<CpaRun, 'realGames' | 'saidRealInReal' | 'saidRealInFake'>>): CpaSummary {
  const rate = run.games ? run.wins / run.games : 0;
  const real = run.realGames;
  const fake = real === undefined ? undefined : run.games - real;
  const difference = real === undefined || fake === undefined || real === 0 || fake === 0 || run.saidRealInReal === undefined || run.saidRealInFake === undefined
    ? null
    : run.saidRealInReal / real - run.saidRealInFake / fake;
  const interval = wilson(run.wins, run.games);
  const tail = fairCoinTail(run.wins, run.games);
  return {
    rate,
    difference,
    interval,
    advantage: 2 * rate - 1,
    advantageInterval: { lo: 2 * interval.lo - 1, hi: 2 * interval.hi - 1 },
    tail,
    found: tail < ALARM_TAIL,
    fewGames: run.games < FEW_GAMES,
  };
}
