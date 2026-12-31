/**
 * Shared browser/Python fixtures: games the page played from fixed bytes —
 * every reply the worked program and the control received (real WebCrypto
 * AES-256-GCM ciphertexts), their answers and whether they won — and the
 * NIST GCM test case 15. The Python kit rebuilds every reply with its own
 * pure-Python AES-256-GCM from the same bytes and must match byte for byte,
 * and its copies of the two programs must give the same answers.
 * Regenerate with WRITE_FIXTURES=1 npx vitest run src/challenge/fixtures.test.ts.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { toHex } from '../schemes/bytes';
import { createKdmGame, EXERCISES, GAME_BYTES, type ExerciseId } from './kdm-game';
import { control, worked } from './strategies';

const FILE = resolve('python/fixtures/cases.json');
const bytesOf = (id: ExerciseId, s: number) => Uint8Array.from({ length: GAME_BYTES }, (_, i) => (s * 101 + i * 29 + id.length * 7) & 255);

async function record(id: ExerciseId, strategy: typeof worked, bytes: Uint8Array) {
  const game = await createKdmGame(id, { randomBytes: () => bytes.slice() });
  const o = game.oracles as unknown as Record<'kdm' | 'encrypt', (a?: unknown) => Promise<Uint8Array>>;
  const calls: { method: string; argument: string | null; reply: string }[] = [];
  const oracle = {
    kdm: async () => {
      const r = await o.kdm();
      calls.push({ method: 'kdm', argument: null, reply: toHex(r) });
      return r;
    },
    encrypt: async (m: Uint8Array) => {
      const r = await o.encrypt(m);
      calls.push({ method: 'encrypt', argument: toHex(m), reply: toHex(r) });
      return r;
    },
  };
  const answer = await strategy(oracle);
  return { calls, answer: toHex(answer), won: (await game.finish(answer as never)).won };
}

type Case = { exercise: ExerciseId; bytes: string; key: string; worked: Awaited<ReturnType<typeof record>>; control: Awaited<ReturnType<typeof record>> };

describe('shared browser/Python fixtures', () => {
  it('cases.json: real games, every reply each program saw, its answer and the outcome', async () => {
    if (process.env.WRITE_FIXTURES) {
      const cases: Case[] = [];
      for (const id of Object.keys(EXERCISES) as ExerciseId[]) {
        for (const s of [1, 2]) {
          const bytes = bytesOf(id, s);
          cases.push({ exercise: id, bytes: toHex(bytes), key: toHex(bytes.subarray(0, 32)), worked: await record(id, worked, bytes), control: await record(id, control, bytes) });
        }
      }
      writeFileSync(FILE, `${JSON.stringify({ gcmTestCase15: { key: 'feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308', nonce: 'cafebabefacedbaddecaf888', plaintext: 'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255', sealed: '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015adb094dac5d93471bdec1a502270e3cc6c' }, cases }, null, 1)}\n`);
    }
    const data = JSON.parse(readFileSync(FILE, 'utf8')) as { cases: Case[] };
    expect(data.cases).toHaveLength(6);
    // Replaying the same bytes gives the same replies, answers and outcomes.
    for (const c of data.cases) {
      const bytes = Uint8Array.from(Buffer.from(c.bytes, 'hex'));
      expect(await record(c.exercise, worked, bytes), c.exercise).toEqual(c.worked);
      expect(await record(c.exercise, control, bytes), c.exercise).toEqual(c.control);
      expect(c.worked.won).toBe(c.worked.answer === c.key);
    }
    expect(data.cases.map((c) => c.worked.won)).toEqual([true, true, false, false, true, true]);
    expect(data.cases.map((c) => c.control.won)).toEqual([false, false, false, false, false, false]);
  });
});
