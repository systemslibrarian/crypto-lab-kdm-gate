/**
 * The Challenge: recover the key. Each game draws a fresh 32-byte key K.
 *
 * oracle.kdm() returns E_K(K): the key encrypted under itself — the one
 * query the chosen-plaintext game never allows. At most once per game.
 * oracle.encrypt(m) returns E_K(m) for a 32-byte message m. At most 4 times.
 * Return K's 32 bytes. You win when they equal K.
 *
 * Schemes (src/schemes/schemes.ts):
 *   envelope  E′: 0x00 ‖ nonce ‖ AES-256-GCM_K(m) ‖ tag, or 0x01 ‖ K ‖ 0^28 when m = K   (61 bytes)
 *   gcm       nonce ‖ AES-256-GCM_K(m) ‖ tag                                         (60 bytes)
 *   xorpad    m ⊕ K                                                                  (32 bytes)
 *
 * Exact best success, from the definitions (docs/attack-challenge.md):
 *   envelope 1 (kdm() returns K in bytes 1–32), xorpad 1 (encrypt(0^32) = K),
 *   gcm: no method is known that does better than guessing a 256-bit key (2^-256 per guess);
 *   the worked program scores 0 there. That is an observation, not a proof.
 *
 * Randomness: GAME_BYTES = 92 bytes per game from one crypto.getRandomValues
 * call — the key (bytes 0–31), then a tape of 60 bytes from which each GCM
 * encryption takes the next 12 as its nonce. The Python kit draws the same way.
 */
import type { StudentGame, StudentQuery, WireValue } from 'crypto-lab-hidden-bit/experiments';
import { handle } from '../schemes/aesgcm';
import { equal, KEY_BYTES, MSG_BYTES, toHex, type Bytes, type RandomBytes } from '../schemes/bytes';
import { ENVELOPE, GCM, XORPAD, type Scheme } from '../schemes/schemes';

export const EXERCISES = {
  envelope: { scheme: ENVELOPE, label: 'E′, the separating envelope' },
  gcm: { scheme: GCM, label: 'AES-256-GCM' },
  xorpad: { scheme: XORPAD, label: 'XOR with the key (a reused one-time pad)' },
} as const satisfies Record<string, { scheme: Scheme; label: string }>;
export type ExerciseId = keyof typeof EXERCISES;

export const MAX_ENCRYPTS = 4;
export const TAPE_BYTES = 12 * (MAX_ENCRYPTS + 1);
export const GAME_BYTES = KEY_BYTES + TAPE_BYTES; // 92

export const KDM_MESSAGE = 'kdm() takes no arguments and may be called once per game.';
export const ENCRYPT_MESSAGE = 'encrypt takes one message of exactly 32 bytes.';
export const BUDGET_MESSAGE = `No encryptions left: at most ${MAX_ENCRYPTS} per game.`;
export const RETURN_MESSAGE = 'Return the key: exactly 32 bytes.';
export const CLOSED_MESSAGE = 'This game is already closed.';

export interface GamePlatform {
  randomBytes(length: number): Uint8Array;
}
const webPlatform: GamePlatform = { randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n)) };

/** The nonce tape: each request takes the next bytes; running out is a programming error. */
export function tape(bytes: Uint8Array): RandomBytes {
  let at = 0;
  return (n) => {
    if (at + n > bytes.length) throw new Error('the game’s random tape ran out');
    const out = bytes.slice(at, at + n) as Bytes;
    at += n;
    return out;
  };
}

const isBlock = (v: unknown): v is Uint8Array => v instanceof Uint8Array && v.length === MSG_BYTES;

export async function createKdmGame(id: ExerciseId, platform: GamePlatform = webPlatform): Promise<StudentGame<Bytes>> {
  const ex = EXERCISES[id];
  if (!ex) throw new TypeError('Unknown construction.');
  const bytes = platform.randomBytes(GAME_BYTES);
  if (!(bytes instanceof Uint8Array) || bytes.length !== GAME_BYTES) throw new Error('Random source returned an invalid byte string.');
  const key = bytes.slice(0, KEY_BYTES) as Bytes;
  const k = handle(key);
  const nonces = tape(bytes.subarray(KEY_BYTES));
  const transcript: StudentQuery[] = [];
  let kdmCalls = 0;
  let encryptCalls = 0;
  let closed = false;
  let failure: Error | undefined;
  const fail = (cause: unknown): never => {
    failure ??= cause instanceof Error ? cause : new Error('The oracle failed.');
    throw failure;
  };
  const checkOpen = (): void => {
    if (failure) throw failure;
    if (closed) throw new Error(CLOSED_MESSAGE);
  };
  const parseResult = (raw: unknown): Bytes => {
    checkOpen();
    if (!isBlock(raw)) return fail(new TypeError(RETURN_MESSAGE));
    return new Uint8Array(raw) as Bytes;
  };
  return {
    oracles: Object.freeze({
      kdm: async (argument: unknown) => {
        checkOpen();
        if (!(argument === undefined || (Array.isArray(argument) && argument.length === 0)) || kdmCalls >= 1) return fail(new RangeError(KDM_MESSAGE));
        kdmCalls++;
        const c = await ex.scheme.encrypt(k, key.slice() as Bytes, nonces);
        checkOpen();
        transcript.push({ method: 'kdm', input: '', output: `${c.length} bytes, first byte ${toHex(c.subarray(0, 1))}` });
        return c as unknown as WireValue;
      },
      encrypt: async (argument: unknown) => {
        checkOpen();
        try {
          if (!isBlock(argument)) throw new TypeError(ENCRYPT_MESSAGE);
          if (encryptCalls >= MAX_ENCRYPTS) throw new RangeError(BUDGET_MESSAGE);
        } catch (error) {
          return fail(error);
        }
        encryptCalls++;
        const c = await ex.scheme.encrypt(k, new Uint8Array(argument as Uint8Array) as Bytes, nonces);
        checkOpen();
        transcript.push({ method: 'encrypt', input: `${toHex((argument as Uint8Array).subarray(0, 4))}…`, output: `${c.length} bytes` });
        return c as unknown as WireValue;
      },
    }),
    parseResult,
    finish: async (answer: Bytes) => {
      const a = parseResult(answer);
      closed = true;
      const won = equal(a, key);
      return {
        won,
        title: won ? 'Recovered: the key' : 'Not recovered',
        detail: won ? `Your 32 bytes are the key, ${toHex(key).slice(0, 16)}…, exactly.` : `Your answer began ${toHex(a).slice(0, 16)}…; the key began ${toHex(key).slice(0, 16)}….`,
        queries: transcript.map((q) => ({ ...q })),
        record: { construction: id, kdmCalls, encryptCalls },
      };
    },
    dispose: () => {
      closed = true;
    },
  };
}
