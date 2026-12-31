/**
 * Randomness and the statistics the games report.
 *
 * The page draws every key, nonce, hidden bit and message from
 * crypto.getRandomValues (`DEFAULT_RANDOM`). Tests inject a seeded byte source
 * through the same `RandomBytes` interface; a unit test pins the default.
 */
import { webRandom, type RandomBytes } from './schemes/bytes';

/** The only random source the UI uses. A unit test pins it to `webRandom`. */
export const DEFAULT_RANDOM: RandomBytes = webRandom;

/** One uniform bit from a byte source. */
export const randomBit = (random: RandomBytes): 0 | 1 => (random(1)[0] & 1) as 0 | 1;

/** Wilson score interval for k successes in n independent trials, 95% (z = 1.96). */
export function wilson(k: number, n: number, z = 1.96): { lo: number; hi: number } {
  if (n === 0) return { lo: 0, hi: 1 };
  const p = k / n;
  const d = 1 + (z * z) / n;
  const c = p + (z * z) / (2 * n);
  const r = z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n));
  return { lo: Math.max(0, (c - r) / d), hi: Math.min(1, (c + r) / d) };
}

/**
 * Two-sided exact binomial tail for a fair coin: the probability that n fair
 * guesses land at least |k − n/2| away from n/2. This is how surprising the
 * observed number of wins would be for an adversary with NO advantage.
 * Each term C(n, j)/2^n is built from the previous one in log space.
 */
export function fairCoinTail(k: number, n: number): number {
  if (!Number.isInteger(k) || !Number.isInteger(n) || k < 0 || k > n) throw new RangeError('need 0 ≤ k ≤ n');
  if (n === 0) return 1;
  const dev = Math.abs(k - n / 2);
  let logTerm = -n * Math.LN2; // j = 0
  let p = 0;
  for (let j = 0; j <= n; j++) {
    if (j > 0) logTerm += Math.log(n - j + 1) - Math.log(j);
    if (Math.abs(j - n / 2) >= dev - 1e-9) p += Math.exp(logTerm);
  }
  return Math.min(1, p);
}

/**
 * The page calls an advantage FOUND only when the wins are this far from
 * chance: a fair-coin adversary does that less than once in a million runs.
 * The 95% interval is shown beside it, but a 95% interval would raise a false
 * alarm in one run in twenty, so it is never the verdict (docs/decisions.md).
 */
export const ALARM_TAIL = 1e-6;

/** Below this many games the page shows a warning beside the interval. */
export const FEW_GAMES = 100;
