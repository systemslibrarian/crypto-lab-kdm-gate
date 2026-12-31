import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { createKdmGame, EXERCISES, MAX_ENCRYPTS, type ExerciseId } from './challenge/kdm-game';
import type { Bytes } from './schemes/bytes';
import { withReading } from './reading';

export const PYTHON_WORKED = `def recover(oracle) -> bytes:
    # The one query the chosen-plaintext game never allows: the key, encrypted under itself.
    c = oracle.kdm()
    if len(c) == 61 and c[0] == 1:
        # The envelope's 01 branch: flag, then the key in clear, then 28 zero bytes.
        return c[1:33]
    # A scheme with no nonce and no tag: E(0...0) is the key itself.
    z = oracle.encrypt(bytes(32))
    if len(z) == 32:
        return z
    # Nothing to read: guess.
    return bytes(32)
`;

export const PYTHON_CONTROL = `def recover(oracle) -> bytes:
    # Control: no KDM query. Read bytes 1-32 of an ordinary ciphertext,
    # as if it had taken the envelope's key branch.
    c = oracle.encrypt(b"A" * 32)
    return (c[1:33] + bytes(32))[:32]
`;

export const PYTHON_STARTER = `def recover(oracle) -> bytes:
    # oracle.kdm() -> E_K(K): the key encrypted under itself (bytes). Once per game.
    # oracle.encrypt(m) -> E_K(m) for a 32-byte message m (bytes). Up to 4 times.
    # Ciphertext lengths tell you the scheme:
    #   61 bytes: E' = flag (1) + nonce (12) + AES-GCM (32) + tag (16), or flag 01 + key + 28 zero bytes
    #   60 bytes: AES-256-GCM = nonce (12) + ciphertext (32) + tag (16)
    #   32 bytes: XOR pad = m XOR K
    c = oracle.kdm()
    # TODO: recover the 32-byte key K. This guesses all zeros.
    return bytes(32)
`;

const JS_WORKED = `async function recover(oracle) {
  const c = await oracle.kdm();
  if (c.length === 61 && c[0] === 1) return c.slice(1, 33);
  const z = await oracle.encrypt(new Uint8Array(32));
  if (z.length === 32) return z;
  return new Uint8Array(32);
}`;
const JS_CONTROL = `async function recover(oracle) {
  const c = await oracle.encrypt(new Uint8Array(32).fill(0x41));
  const out = new Uint8Array(32);
  out.set(c.subarray(1, 33));
  return out;
}`;
const starter = `async function recover(oracle) {
  const c = await oracle.kdm();
  return new Uint8Array(32);
}`;

const apiHint = 'async function recover(oracle) returns the 32-byte key. await oracle.kdm() returns E_K(K) once per game; await oracle.encrypt(m) returns E_K(m) for a 32-byte m, at most 4 times.';
const pythonApiHint = `def recover(oracle) -> bytes: return the 32-byte key K. oracle.kdm() returns E_K(K), the key encrypted under itself, as bytes; call it at most once. oracle.encrypt(m) returns E_K(m) for a 32-byte message m; at most ${MAX_ENCRYPTS} calls.`;

const QUICK_REFERENCE: readonly [string, string][] = [
  ['Follow the starter', 'Your function is <code>def recover(oracle) -&gt; bytes</code>. It returns the key: exactly 32 bytes.'],
  ['Synchronous functions', 'Call the oracle without <code>await</code>: <code>c = oracle.kdm()</code>. A program that starts with <code>async def</code> must write <code>await oracle.kdm()</code>.'],
  ['Return shapes', 'Both <code>oracle.kdm()</code> and <code>oracle.encrypt(m)</code> return <code>bytes</code>. Slice them like a list: <code>c[0]</code> is the first byte, <code>c[1:33]</code> the next 32.'],
  ['Helpers:', ''],
  ['Compare bytes', ''],
];

function adaptQuickReference(panel: HTMLElement): void {
  const helpers = panel.querySelector<HTMLElement>('#student-python-helpers-help');
  if (helpers) {
    helpers.textContent = 'This game hands you bytes; slicing, len() and bytes(32) are all you need.';
    helpers.dataset.labReference = 'kdm-gate';
  }
  for (const item of panel.querySelectorAll<HTMLLIElement>('#student-python-reference li')) {
    const text = item.textContent ?? '';
    const match = QUICK_REFERENCE.find(([start]) => text.startsWith(start));
    if (!match) continue;
    if (match[1]) {
      item.innerHTML = match[1];
      item.dataset.labReference = 'kdm-gate';
    } else item.remove();
  }
}

const EXPLAIN: Readonly<Record<ExerciseId, { best: string; why: string; control: string }>> = {
  envelope: {
    best: '100%',
    why: 'E′ passes the chosen-plaintext game, but asked for E′_K(K) it takes its 01 branch and writes K in bytes 1–32. One KDM query, the whole key, every game.',
    control: 'Success 0%: without the KDM query every reply is an ordinary GCM ciphertext; bytes 1–32 are a nonce and ciphertext, not the key.',
  },
  gcm: {
    best: 'no known method beats guessing a 256-bit key',
    why: 'AES-GCM encrypts K like any other message: a fresh nonce, a ciphertext and a tag. No method is known that reads K from it, and the worked program scores 0%. That is an observation about these programs, not a proof that AES-GCM is KDM-secure.',
    control: 'Success 0%.',
  },
  xorpad: {
    best: '100%',
    why: 'The KDM query is harmless here — K ⊕ K is all zeros — but the scheme fails the chosen-plaintext game outright: encrypting 0…0 returns K. Failing KDM and failing IND-CPA are different failures, and this scheme has the second.',
    control: 'Success 0%: bytes 1–32 of A…A ⊕ K are shifted by one byte.',
  },
};

function exercise(id: ExerciseId): StudentExercise<Bytes> {
  const ex = EXERCISES[id];
  const e = EXPLAIN[id];
  return {
    id,
    label: ex.label,
    description: `Each game draws a fresh 32-byte key K for ${ex.label}. You may ask once for the encryption of K under itself, and up to ${MAX_ENCRYPTS} times for the encryption of messages you choose. Return K.`,
    inputHint: 'oracle.kdm() returns E_K(K) once per game; oracle.encrypt(m) returns E_K(m) for a 32-byte m.',
    apiHint,
    metric: {
      kind: 'recovery',
      explanation: `Success rate = games in which you returned K exactly ÷ games. Each game draws a new key and new nonces. The 95% interval is the Wilson interval. The best possible success here: ${e.best}.`,
    },
    card: withReading('challenge', {
      construction: ex.label,
      game: 'Each game is real: a fresh key from crypto.getRandomValues, and AES-256-GCM through WebCrypto for the envelope and GCM schemes. The KDM oracle encrypts the key itself, as Black, Rogaway and Shrimpton’s game allows and the chosen-plaintext game never does.',
      budget: `One kdm() call and ${MAX_ENCRYPTS} encrypt() calls per game.`,
      predict: 'Before you run: for each scheme, can one KDM query reveal K? Can ordinary encryptions?',
    }),
    starter,
    python: { starter: PYTHON_STARTER, apiHint: pythonApiHint },
    worked: {
      source: JS_WORKED,
      pythonSource: PYTHON_WORKED,
      title: 'Ask for E_K(K) and read it; try E_K(0…0) where there is no nonce',
      prediction: e.best === '100%' ? 'Success 100%.' : 'Success 0%.',
      explanation: e.why,
      extension: {
        source: JS_CONTROL,
        pythonSource: PYTHON_CONTROL,
        title: 'Control: read an ordinary ciphertext as if it were the key branch',
        prediction: 'Success 0%.',
        explanation: e.control,
      },
    },
    createGame: () => createKdmGame(id),
  };
}

export const kdmExercises: readonly StudentExercise<Bytes>[] = (Object.keys(EXERCISES) as ExerciseId[]).map(exercise);

export function mountKdmChallenge(panel: HTMLElement): void {
  mountStudentWorkspace(panel, {
    exercises: kdmExercises,
    kind: 'Recover',
    level: 'Advanced',
    goal: 'Recover the key: write a Python program that may ask a scheme to encrypt its own key — and find out which schemes give it up, and why.',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    intro: 'In the chosen-plaintext game you can only ask for encryptions of messages you can write down. Here you get one extra question: the encryption of the key under itself. Three schemes; for each, find out whether that question — or any ordinary one — hands you the key.',
    rules: `oracle.kdm() takes no arguments and may be called once. oracle.encrypt(m) takes exactly 32 bytes, at most ${MAX_ENCRYPTS} times. Return exactly 32 bytes. A second kdm(), a fifth encrypt(), a bad argument, a malformed answer, an error or a timeout stops the whole batch.`,
    runtimeHint: 'Each game runs your program again from the start, with a new key. Python runs in a separate worker. A game that takes longer than 4 seconds stops the worker; the next Run starts a new one.',
    traceHint: 'The record shows, for each game, every call you made and the length and first byte of each reply.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Before running, predict for each scheme whether one KDM query, or ordinary encryptions, can reveal K.',
        'Run the starter, the worked program and the control on each scheme. Do the results match your predictions?',
        'Explain why the envelope passes the chosen-plaintext game (exhibit 03) and still gives up its key here.',
        'The XOR pad gives nothing away to the KDM query. Say which game it fails instead, and why that is a different failure.',
      ],
      handIn: 'Hand in your Python program, your predictions, the measured success rates, and one paragraph on what “secure in the chosen-plaintext game” does and does not promise.',
      link: { href: 'https://github.com/systemslibrarian/crypto-lab-kdm-gate/blob/main/docs/attack-challenge.md', label: 'Instructor and student worksheet' },
    },
    defaultTrials: 16,
    maxTrials: 1000,
    pythonKit: { href: 'kdm-gate-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'kdm-gate-key-recovery-experiment.json',
    onMount: adaptQuickReference,
  });
}
