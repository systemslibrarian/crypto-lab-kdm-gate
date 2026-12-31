import { createCipheriv } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { toHex } from '../schemes/bytes';
import {
  BUDGET_MESSAGE, CLOSED_MESSAGE, createKdmGame, ENCRYPT_MESSAGE, EXERCISES, GAME_BYTES, KDM_MESSAGE, RETURN_MESSAGE, type ExerciseId,
} from './kdm-game';
import { control, worked } from './strategies';

const fixed = (seed: number) => ({ randomBytes: (n: number) => Uint8Array.from({ length: n }, (_, i) => (seed * 131 + i * 17 + 5) & 255) });
type O = { kdm(a?: unknown): Promise<unknown>; encrypt(a?: unknown): Promise<unknown> };
const oracles = (g: { oracles: unknown }) => g.oracles as O;

async function wins(id: ExerciseId, strategy: typeof worked, games = 6): Promise<number> {
  let n = 0;
  for (let s = 0; s < games; s++) {
    const game = await createKdmGame(id, fixed(s));
    if ((await game.finish(await strategy(oracles(game) as never) as never)).won) n++;
  }
  return n;
}

describe('the KDM Challenge game', () => {
  it('the worked program wins exactly as predicted: envelope 1, gcm 0, xorpad 1; the control and the starter never win', async () => {
    // Derived from the definitions before running (docs/attack-challenge.md).
    expect(await wins('envelope', worked)).toBe(6);
    expect(await wins('gcm', worked)).toBe(0);
    expect(await wins('xorpad', worked)).toBe(6);
    for (const id of Object.keys(EXERCISES) as ExerciseId[]) expect(await wins(id, control), id).toBe(0);
    const starter = async (o: O) => {
      await o.kdm();
      return new Uint8Array(32);
    };
    for (const id of Object.keys(EXERCISES) as ExerciseId[]) expect(await wins(id, starter as never), id).toBe(0);
  });

  it('the replies are the schemes’ real ciphertexts: E′_K(K) = 01 ‖ K ‖ 0^28; GCM matches node:crypto; the XOR pad returns m ⊕ K', async () => {
    const bytes = fixed(9).randomBytes(GAME_BYTES);
    const K = bytes.subarray(0, 32);
    const env = await createKdmGame('envelope', fixed(9));
    expect(toHex((await oracles(env).kdm()) as Uint8Array)).toBe(`01${toHex(K)}${'00'.repeat(28)}`);
    // The first GCM nonce is the first 12 bytes of the tape after the key.
    const gcm = await createKdmGame('gcm', fixed(9));
    const nonce = bytes.subarray(32, 44);
    const c = createCipheriv('aes-256-gcm', K, nonce);
    const body = Buffer.concat([c.update(K), c.final()]).toString('hex') + c.getAuthTag().toString('hex');
    expect(toHex((await oracles(gcm).kdm()) as Uint8Array)).toBe(toHex(nonce) + body);
    // An ordinary envelope encryption after the key branch takes the FIRST nonce (the key branch draws none).
    const e2 = (await oracles(env).encrypt(new Uint8Array(32))) as Uint8Array;
    expect(e2[0]).toBe(0);
    expect(toHex(e2.subarray(1, 13))).toBe(toHex(nonce));
    // A second GCM encryption takes the NEXT 12 tape bytes, and encrypts the message asked for.
    const A = new Uint8Array(32).fill(0x41);
    const nonce2 = bytes.subarray(44, 56);
    const c2 = createCipheriv('aes-256-gcm', K, nonce2);
    const body2 = Buffer.concat([c2.update(A), c2.final()]).toString('hex') + c2.getAuthTag().toString('hex');
    expect(toHex((await oracles(gcm).encrypt(A)) as Uint8Array)).toBe(toHex(nonce2) + body2);
    const xp = await createKdmGame('xorpad', fixed(9));
    expect(toHex((await oracles(xp).kdm()) as Uint8Array)).toBe('00'.repeat(32));
    expect(toHex((await oracles(xp).encrypt(new Uint8Array(32))) as Uint8Array)).toBe(toHex(K));
    expect(toHex((await oracles(xp).encrypt(A)) as Uint8Array)).toBe(toHex(K.map((k) => k ^ 0x41)));
  });

  it('scores by comparing with the key: a right answer wins, any other 32 bytes lose', async () => {
    const K = fixed(4).randomBytes(GAME_BYTES).slice(0, 32);
    const g = await createKdmGame('gcm', fixed(4));
    expect((await g.finish(K)).won).toBe(true);
    const h = await createKdmGame('gcm', fixed(4));
    const off = K.slice();
    off[31] ^= 1;
    expect((await h.finish(off)).won).toBe(false);
  });

  it('fails closed: kdm with arguments or twice, a fifth encryption, a message that is not 32 bytes, a malformed answer, sticky failure, a closed game', async () => {
    const g1 = await createKdmGame('envelope', fixed(1));
    await expect(oracles(g1).kdm([1])).rejects.toThrow(KDM_MESSAGE);
    await expect(oracles(g1).kdm()).rejects.toThrow(KDM_MESSAGE); // sticky
    const g2 = await createKdmGame('envelope', fixed(1));
    await oracles(g2).kdm([]);
    await expect(oracles(g2).kdm()).rejects.toThrow(KDM_MESSAGE);
    const g3 = await createKdmGame('gcm', fixed(2));
    for (let i = 0; i < 4; i++) await oracles(g3).encrypt(new Uint8Array(32));
    await expect(oracles(g3).encrypt(new Uint8Array(32))).rejects.toThrow(BUDGET_MESSAGE);
    for (const bad of [new Uint8Array(31), new Uint8Array(33), 'a'.repeat(32), [1, 2, 3], undefined]) {
      const g = await createKdmGame('xorpad', fixed(3));
      await expect(oracles(g).encrypt(bad)).rejects.toThrow(ENCRYPT_MESSAGE);
      await expect(oracles(g).encrypt(new Uint8Array(32))).rejects.toThrow(ENCRYPT_MESSAGE); // sticky failure
    }
    for (const bad of [new Uint8Array(31), new Uint8Array(33), 'k'.repeat(32), null, [0, 1]]) {
      const g = await createKdmGame('envelope', fixed(5));
      expect(() => g.parseResult(bad)).toThrow(RETURN_MESSAGE);
    }
    const g4 = await createKdmGame('envelope', fixed(6));
    await g4.finish(new Uint8Array(32));
    await expect(oracles(g4).kdm()).rejects.toThrow(CLOSED_MESSAGE);
    await expect(g4.finish(new Uint8Array(32))).rejects.toThrow(CLOSED_MESSAGE);
  });

  it('draws exactly 92 random bytes per game in one call, and refuses a bad random source', async () => {
    const calls: number[] = [];
    await createKdmGame('envelope', { randomBytes: (n) => (calls.push(n), new Uint8Array(n)) });
    expect(calls).toEqual([92]);
    await expect(createKdmGame('gcm', { randomBytes: () => new Uint8Array(91) })).rejects.toThrow(/invalid byte string/);
    await expect(createKdmGame('nope' as ExerciseId)).rejects.toThrow(/Unknown construction/);
  });
});
