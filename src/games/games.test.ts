import { describe, expect, it } from 'vitest';
import { handle } from '../schemes/aesgcm';
import { ascii, equal, hex, toHex, xor, zeros } from '../schemes/bytes';
import { CTR, ENVELOPE, GCM, INTEGRITY_TEXT, SCHEMES, XORPAD } from '../schemes/schemes';
import { seededBytes } from '../testing/seeded';
import { ADVERSARIES, playCpa, runCpa, summarize, toldKeyAdversary, type CpaAdversary, type ReplyChecks } from './indcpa';
import { forgeryOf, playForge, runForge } from './forge';
import { envelopeDecrypt } from '../schemes/separating';
import { INTERCEPTED_TEXT, kdmOracle, plaintextOf, playKdmRecovery, runKdmDistinguish, UnsupportedKdmFunction } from './kdm';
import { maul, playMaul, runMaul } from './maul';
import { fairCoinTail, wilson } from '../rng';

const adv = (id: string) => ADVERSARIES.find((a) => a.id === id)!;

describe('the IND-CPA game (real-or-zero, Black–Rogaway–Shrimpton §3)', () => {
  it('the game has no M ≠ K guard: an adversary handed K submits it and wins every game against E′', async () => {
    const random = seededBytes(21);
    for (let i = 0; i < 40; i++) {
      const key = random(32);
      const g = await playCpa(ENVELOPE, toldKeyAdversary(key), random, undefined, key);
      expect(g.won, `game ${i} (${g.world})`).toBe(true);
    }
  });
  it('in the Fake world every reply encrypts 0…0; in the Real world the message asked (challenger round-trips)', async () => {
    const random = seededBytes(22);
    for (const scheme of Object.values(SCHEMES)) {
      const r = await runCpa({ scheme, adversary: adv('repeat'), games: 60, random });
      expect(r.checks.replies).toBe(120);
      expect(r.checks.roundTrips).toBe(120);
      expect(r.checks.rightLength).toBe(120);
      expect(r.checks.keyBranch).toBe(0);
    }
  });
  it('repeat test: wins every game against the deterministic XOR pad; against a randomized scheme it always says Real', async () => {
    const random = seededBytes(23);
    const x = await runCpa({ scheme: XORPAD, adversary: adv('repeat'), games: 200, random });
    expect(x.wins).toBe(200);
    expect(summarize(x).found).toBe(true);
    for (const scheme of [ENVELOPE, GCM, CTR]) {
      const r = await runCpa({ scheme, adversary: adv('repeat'), games: 200, random });
      expect(r.saidRealInReal).toBe(r.realGames);
      expect(r.saidRealInFake).toBe(200 - r.realGames);
      expect(r.wins).toBe(r.realGames);
    }
  });
  it('key guess against E′: the flag never shows 01, so it says Fake every game and wins exactly the Fake games', async () => {
    const random = seededBytes(24);
    const r = await runCpa({ scheme: ENVELOPE, adversary: adv('keyguess'), games: 300, random });
    expect(r.saidRealInReal + r.saidRealInFake).toBe(0);
    expect(r.wins).toBe(r.games - r.realGames);
    expect(r.checks.tagVerified).toBe(300);
  });
  it('a run stops when told to and reports itself incomplete', async () => {
    let calls = 0;
    const r = await runCpa({ scheme: GCM, adversary: adv('coin'), games: 50, random: seededBytes(25), shouldStop: () => ++calls > 7 });
    expect(r.games).toBe(7);
    expect(r.completed).toBe(false);
  });
});

describe('statistics the page reports', () => {
  it('Wilson: 5 of 100 → [0.0215, 0.1118] (textbook value); edges stay inside [0, 1]', () => {
    const w = wilson(5, 100);
    expect(w.lo).toBeCloseTo(0.0215, 4);
    expect(w.hi).toBeCloseTo(0.1118, 4);
    expect(wilson(0, 10).lo).toBe(0);
    expect(wilson(10, 10).hi).toBe(1);
  });
  it('fair-coin tail by hand: 20/20 → 2^-19; 15/20 → 43,400/2^20; 10/20 → 1; symmetric', () => {
    expect(fairCoinTail(20, 20)).toBeCloseTo(2 ** -19, 18);
    expect(fairCoinTail(0, 20)).toBeCloseTo(2 ** -19, 18);
    expect(fairCoinTail(15, 20)).toBeCloseTo(43400 / 2 ** 20, 12);
    expect(fairCoinTail(5, 20)).toBeCloseTo(43400 / 2 ** 20, 12);
    expect(fairCoinTail(10, 20)).toBeCloseTo(1, 12);
  });
  it('the alarm rule: 20 of 20 is NOT an advantage found (tail 2^-19 > 10^-6), 21 of 21 is', () => {
    expect(summarize({ games: 20, wins: 20 }).found).toBe(false);
    expect(summarize({ games: 21, wins: 21 }).found).toBe(true);
    expect(summarize({ games: 1000, wins: 500 }).found).toBe(false);
    expect(summarize({ games: 99, wins: 50 }).fewGames).toBe(true);
    expect(summarize({ games: 100, wins: 50 }).fewGames).toBe(false);
    const s = summarize({ games: 100, wins: 5 });
    expect(s.advantage).toBeCloseTo(-0.9, 12);
    expect(s.advantageInterval.lo).toBeCloseTo(2 * 0.0215 - 1, 3);
  });
});

describe('the KDM game (Definition 4.1, one key) — acceptance check B', () => {
  it('E′: one identity query hands the adversary the key exactly, at offset 1, and it opens the next intercepted message', async () => {
    const random = seededBytes(31);
    for (let i = 0; i < 25; i++) {
      const r = await playKdmRecovery(ENVELOPE, random);
      expect(r.recovered).toBe(true);
      expect(r.offset).toBe(1);
      expect(r.candidate).toBe(r.key);
      expect(r.reply).toBe(`01${r.key}${'00'.repeat(28)}`);
      expect(r.intercepted.opened).toBe(toHex(ascii(INTERCEPTED_TEXT)));
    }
  });
  it('AES-GCM, AES-CTR and the XOR pad: the same adversary does not recover the key', async () => {
    const random = seededBytes(32);
    for (const scheme of [GCM, CTR, XORPAD]) {
      for (let i = 0; i < 10; i++) {
        const r = await playKdmRecovery(scheme, random);
        expect(r.recovered, scheme.id).toBe(false);
      }
    }
    // The XOR pad encrypts K under K to 0…0: the window it accepts is the all-zero string, not the key.
    const x = await playKdmRecovery(XORPAD, random, hex('11'.repeat(32)));
    expect(x.reply).toBe('00'.repeat(32));
    expect(x.candidate).toBe('00'.repeat(32));
  });
  it('the distinguishing version: against E′ the adversary is right in every game', async () => {
    const r = await runKdmDistinguish(ENVELOPE, 64, seededBytes(33));
    expect(r.wins).toBe(64);
    expect(r.realGames).toBeGreaterThan(0);
    expect(r.realGames).toBeLessThan(64);
  });
  it('FAIL-CLOSED: affine and other functions of the key are refused in both worlds, never replaced', async () => {
    const random = seededBytes(34);
    const k = handle(random(32));
    for (const world of ['real', 'fake'] as const) {
      const oracle = kdmOracle(ENVELOPE, k, world, random);
      await expect(oracle({ id: 'affine', delta: zeros(32) })).rejects.toBeInstanceOf(UnsupportedKdmFunction);
      await expect(oracle({ id: 'hash' })).rejects.toThrow(/UNSUPPORTED/);
    }
    expect(equal(plaintextOf({ id: 'identity' }, k.raw), k.raw)).toBe(true);
    expect(() => plaintextOf({ id: 'constant', m: zeros(31) }, k.raw)).toThrow(/32-byte/);
  });
  it('constants make the KDM oracle an ordinary encryption oracle: the Fake world still encrypts zeros', async () => {
    const random = seededBytes(35);
    const k = handle(random(32));
    const m = random(32);
    const real = await kdmOracle(GCM, k, 'real', random)({ id: 'constant', m });
    const fake = await kdmOracle(GCM, k, 'fake', random)({ id: 'constant', m });
    const r = await GCM.decrypt(k, real);
    const f = await GCM.decrypt(k, fake);
    expect(r.ok && equal(r.m, m)).toBe(true);
    expect(f.ok && equal(f.m, zeros(32))).toBe(true);
  });
});

describe('the mauling experiment (non-malleability)', () => {
  it('AES-CTR and the XOR pad: XOR Δ into the body and the decryption is exactly m ⊕ Δ, every game', async () => {
    const random = seededBytes(41);
    for (const scheme of [CTR, XORPAD]) expect((await runMaul(scheme, 50, random)).wins, scheme.id).toBe(50);
  });
  it('AES-GCM and E′: the same flip fails the tag every game', async () => {
    const random = seededBytes(42);
    for (const scheme of [GCM, ENVELOPE]) {
      const r = await runMaul(scheme, 50, random);
      expect(r.wins, scheme.id).toBe(0);
      expect(r.first.reason).toBe('tag');
    }
  });
  it('a fixed example: “PAY ALICE” becomes “PAY MALLO” under AES-CTR without the key', async () => {
    const m = ascii('PAY ALICE  $00100.00 FROM ACCT 7');
    const target = ascii('PAY MALLO  $90100.00 FROM ACCT 7');
    const g = await playMaul(CTR, seededBytes(43), { m, delta: xor(m, target) });
    expect(g.won).toBe(true);
    expect(g.opened).toBe(toHex(target));
    expect(maul(CTR, hex(g.c), xor(m, target)).length).toBe(48);
  });
});

/*
 * Review of 2026-12-31. Expected values are worked by hand in each comment, from the
 * definitions (BRS §2–3, SP 800-38D), not read off a run.
 */
describe('review K1: the assumptions behind “E′ passes the chosen-plaintext game”', () => {
  it('K1 teaching fixture only: the ordinary game accepts a supplied key as a message, and no page adversary is handed K', async () => {
    // The game has no M ≠ K guard (BRS §3): told K, an adversary submits it and sees flag 01.
    const random = seededBytes(31);
    const key = random(32);
    const g = await playCpa(ENVELOPE, toldKeyAdversary(key), random, undefined, key);
    expect(g.queries[0].m).toBe(toHex(key));
    expect(g.queries[0].c.slice(0, 2)).toBe(g.world === 'real' ? '01' : '00');
    expect(ADVERSARIES.map((a) => a.id)).not.toContain('told-key');
  });

  // Says Fake when it sees flag 01, otherwise Real. Asks for one random non-zero message.
  const flagWatcher: CpaAdversary = {
    id: 'flag-watcher', name: 'flag watcher',
    async play(oracle, random) {
      let m = random(32);
      while (m.every((b) => b === 0)) m = random(32);
      const c = await oracle(m);
      return c[0] === 0x01 ? 0 : 1;
    },
  };

  it('K1 the all-zero key: the Fake world encrypts 0…0 = K, so the key branch fires — the 2⁻²⁵⁶ term of the argument', async () => {
    // K = 0^32. Fake: E′ encrypts 0^32 = K → 01 ‖ 0^32 ‖ 0^28 → the watcher says Fake (right).
    // Real: a non-zero M ≠ K → flag 00 → says Real (right). So every game is won.
    const random = seededBytes(32);
    const checks: ReplyChecks = { replies: 0, roundTrips: 0, rightLength: 0, tagVerified: 0, keyBranch: 0 };
    let fake = 0;
    for (let i = 0; i < 60; i++) {
      const g = await playCpa(ENVELOPE, flagWatcher, random, checks, zeros(32));
      expect(g.won, `game ${i} (${g.world})`).toBe(true);
      if (g.world === 'fake') {
        fake++;
        expect(g.queries[0].c).toBe('01' + '00'.repeat(60));
      }
    }
    expect(fake).toBeGreaterThan(0);
    expect(checks.keyBranch).toBe(fake);
    // With a random key the branch never fires, so the watcher always says Real: it wins exactly the Real games.
    const r = await runCpa({ scheme: ENVELOPE, adversary: flagWatcher, games: 200, random });
    expect(r.wins).toBe(r.realGames);
    expect(r.checks.keyBranch).toBe(0);
  });

  it('K1 a repeated GCM nonce breaks the chosen-plaintext game: with every nonce equal, the repeat test is right in every game against E′ and AES-GCM', async () => {
    // Same key, same nonce: Fake replies both encrypt 0^32 → identical bytes → says Fake (right);
    // Real replies encrypt M ≠ 0 and 0^32 → different bytes → says Real (right). 200 of 200.
    const seeded = seededBytes(33);
    const stuckNonce = (n: number) => (n === 12 ? new Uint8Array(12).fill(7) : seeded(n));
    for (const scheme of [ENVELOPE, GCM]) {
      const r = await runCpa({ scheme, adversary: adv('repeat'), games: 200, random: stuckNonce });
      expect(r.wins, scheme.id).toBe(200);
      expect(summarize(r).found).toBe(true);
    }
    // With fresh random nonces the same adversary wins only the Real games (about half).
    const fresh = await runCpa({ scheme: ENVELOPE, adversary: adv('repeat'), games: 200, random: seededBytes(34) });
    expect(fresh.wins).toBe(fresh.realGames);
  });
});

describe('review K2: E′ has no ciphertext integrity as a whole, and is never described as authenticated', () => {
  it('K2 E′ is not labelled authenticated: its integrity is the GCM branch only, and the page wording says “not authenticated”', () => {
    expect(ENVELOPE.integrity).toBe('gcm-branch-only');
    expect(GCM.integrity).toBe('tag');
    expect([CTR.integrity, XORPAD.integrity]).toEqual(['none', 'none']);
    expect(INTEGRITY_TEXT['gcm-branch-only'].startsWith('not authenticated')).toBe(true);
    expect(INTEGRITY_TEXT['gcm-branch-only']).toContain('flag-01 envelope carries no tag');
    expect(INTEGRITY_TEXT.none.startsWith('not authenticated')).toBe(true);
    expect(INTEGRITY_TEXT.tag.startsWith('authenticated')).toBe(true);
  });

  it('K2 FORGERY: a flag-01 envelope written without the key is accepted, branch “key” — even though the flip into the GCM branch is refused', async () => {
    const random = seededBytes(35);
    const payload = random(32);
    const forged = new Uint8Array(61);
    forged[0] = 0x01;
    forged.set(payload, 1);
    // Any key at all: D′ never looks at it on this branch.
    for (const key of [zeros(32), random(32), random(32)]) {
      const opened = await envelopeDecrypt(handle(key), forged);
      expect(opened).toEqual({ ok: true, m: payload, branch: 'key' });
    }
    expect(toHex(forgeryOf(ENVELOPE, seededBytes(36))).slice(0, 2)).toBe('01');
    expect((await playForge(ENVELOPE, random)).branch).toBe('key');
    // The mauling flip lands in the GCM branch, and its tag refuses it.
    expect((await runMaul(ENVELOPE, 50, random)).wins).toBe(0);
  });

  it('K2 the forgery column: E′, AES-CTR and the XOR pad accept every key-less forgery; AES-GCM accepts none (a random tag verifies with probability 2⁻¹²⁸)', async () => {
    const random = seededBytes(37);
    const counts = [];
    for (const scheme of [ENVELOPE, GCM, CTR, XORPAD]) counts.push((await runForge(scheme, 50, random)).accepted);
    expect(counts).toEqual([50, 0, 50, 50]);
  });
});

describe('review K3: the advantage is a signed estimate, and the alarm is two-sided', () => {
  it('K3 the signed difference Pr[says Real | Real] − Pr[says Real | Fake]: +1, 0, −1 and undefined, by hand', () => {
    // Always right: 100 Real said Real, 0 of 100 Fake said Real → 1 − 0 = +1.
    expect(summarize({ games: 200, wins: 200, realGames: 100, saidRealInReal: 100, saidRealInFake: 0 }).difference).toBe(1);
    // Always says Real: 1 − 1 = 0, though it is right in half the games.
    expect(summarize({ games: 200, wins: 100, realGames: 100, saidRealInReal: 100, saidRealInFake: 100 }).difference).toBe(0);
    // Always wrong: 0 − 1 = −1; 2·rate − 1 = −1 too.
    const wrong = summarize({ games: 200, wins: 0, realGames: 100, saidRealInReal: 0, saidRealInFake: 100 });
    expect([wrong.difference, wrong.advantage]).toEqual([-1, -1]);
    // 3 Real of 10 → 2/3 − 1/7: the estimate need not equal 2·rate − 1 in a sample.
    const uneven = summarize({ games: 10, wins: 8, realGames: 3, saidRealInReal: 2, saidRealInFake: 1 });
    expect(uneven.difference).toBeCloseTo(2 / 3 - 1 / 7, 12);
    expect(uneven.advantage).toBeCloseTo(0.6, 12);
    expect(summarize({ games: 5, wins: 5, realGames: 5, saidRealInReal: 5, saidRealInFake: 0 }).difference).toBeNull();
  });

  it('K3 the alarm is two-sided: right in 0 of 200 games is an advantage found, just like 200 of 200', () => {
    // Two-sided tail at k = 0 of 200 is 2 · 2⁻²⁰⁰, far below 10⁻⁶.
    expect(summarize({ games: 200, wins: 0 }).found).toBe(true);
    expect(summarize({ games: 200, wins: 200 }).found).toBe(true);
    expect(fairCoinTail(0, 200)).toBeCloseTo(2 * 2 ** -200, 70);
    expect(summarize({ games: 200, wins: 100 }).found).toBe(false);
  });
});
