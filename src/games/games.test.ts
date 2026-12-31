import { describe, expect, it } from 'vitest';
import { handle } from '../schemes/aesgcm';
import { ascii, equal, hex, toHex, xor, zeros } from '../schemes/bytes';
import { CTR, ENVELOPE, GCM, SCHEMES, XORPAD } from '../schemes/schemes';
import { seededBytes } from '../testing/seeded';
import { ADVERSARIES, playCpa, runCpa, summarize, toldKeyAdversary } from './indcpa';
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
