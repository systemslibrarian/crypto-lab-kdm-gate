#!/usr/bin/env node
/*
 * Mutation runner (§4.1c). Every mutation is a CONCRETE PATCH — file, an anchor
 * that must occur exactly once, its replacement — never a sentence. A KILL is
 * defined by four rules, all enforced here:
 *   1. the owning test PASSED unmutated, in this same run;
 *   2. the patch actually CHANGED the file (anchor found exactly once);
 *   3. the run served the MUTATED code — the built bundle's hash moved;
 *   4. a patch that does not compile is DOES NOT BUILD, never a kill.
 * A red run whose output is a build error, a server that never started or a
 * refused connection is classified, not counted. Playwright runs with CI=1 so
 * `reuseExistingServer` is off and no stale server can answer.
 *
 * The records in mutations/observed.json are written by this script from what
 * it ran. Nothing in that file is typed by hand.
 *
 * Usage: node scripts/mutate.mjs            all mutations
 *        node scripts/mutate.mjs M03 M07    selected ids
 */
import { execSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, readdirSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { stripVTControlCharacters } from 'node:util';

// Both runners treat the name as a REGULAR EXPRESSION. An unescaped "[00]" in a
// test name once matched nothing, ran zero tests and passed — the §4.1e hazard —
// so names are escaped here AND every owner run must report a nonzero count.
const re = (name) => name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const UNIT = (name) => `npx vitest run -t ${JSON.stringify(re(name))}`;
// --retries=0: a retry that passes on a lucky draw would read as a survivor.
const CLAIM = (name) => `npx playwright test --project=claims --retries=0 -g ${JSON.stringify(re(name))}`;
const A11Y = `npx playwright test --project=a11y --retries=0 -g "dark theme$"`;

export const MUTATIONS = [
  {
    id: 'M01', what: 'the flag byte omitted from ordinary envelopes: 60 bytes, not 61',
    file: 'src/schemes/separating.ts',
    anchor: '  return concat(Uint8Array.of(FLAG_GCM), nonce, await gcmSeal(k, nonce, m));',
    replace: '  return concat(nonce, await gcmSeal(k, nonce, m));',
    owner: UNIT('1,000 seeded messages m ≠ k'),
  },
  {
    id: 'M02', what: 'the m = k branch encrypts instead of leaking (shown on the page)',
    file: 'src/schemes/separating.ts',
    anchor: '  if (equal(m, k.raw)) return concat(Uint8Array.of(FLAG_KEY), k.raw, zeros(KEY_PAD_BYTES));',
    replace: '  if (equal(m, k.raw) && m.length < 0) return concat(Uint8Array.of(FLAG_KEY), k.raw, zeros(KEY_PAD_BYTES));',
    owner: CLAIM('the key-dependent game: the key read from the reply equals the real key'),
  },
  {
    id: 'M03', what: 'the KDM game compares the answer with a different key',
    file: 'src/games/kdm.ts',
    anchor: '  const recovered = candidate !== null && equal(candidate, raw);',
    replace: '  const recovered = candidate !== null && equal(candidate, raw.map((b) => b ^ 1));',
    owner: UNIT('E′: one identity query hands the adversary the key exactly'),
  },
  {
    id: 'M04', what: 'decryption ignores an unknown flag and tries GCM',
    file: 'src/schemes/separating.ts',
    anchor: "  if (flag !== FLAG_GCM) return { ok: false, reason: 'flag' };",
    replace: "  if (flag !== FLAG_GCM && flag < 0) return { ok: false, reason: 'flag' };",
    owner: UNIT('unknown flag: 02, 80, ff'),
  },
  {
    id: 'M05', what: 'a fixed all-zero nonce: encryption is deterministic',
    file: 'src/schemes/separating.ts',
    anchor: '  const nonce = random(NONCE_BYTES);',
    replace: '  const nonce = random(NONCE_BYTES).fill(0);',
    owner: UNIT('two encryptions of one message differ'),
  },
  {
    id: 'M06', what: 'the mauling adversary XORs Δ at the wrong offset (shown on the page)',
    file: 'src/games/maul.ts',
    anchor: '  for (let i = 0; i < MSG_BYTES; i++) out[scheme.bodyOffset + i] ^= delta[i];',
    replace: '  for (let i = 0; i < MSG_BYTES; i++) out[scheme.bodyOffset + i - (scheme.bodyOffset > 0 ? 1 : 0)] ^= delta[i];',
    owner: CLAIM('flip a bit: AES-CTR delivers m ⊕ Δ and node:crypto agrees'),
  },
  {
    id: 'M07', what: 'the Fake world encrypts the real message too: no hidden world',
    file: 'src/games/indcpa.ts',
    anchor: "    const plain = world === 'real' ? m.slice() : zeros(m.length);",
    replace: "    const plain = world === 'real' || m.length > 0 ? m.slice() : zeros(m.length);",
    owner: UNIT('repeat test: wins every game against the deterministic XOR pad'),
  },
  {
    id: 'M08', what: 'the alarm rule falls back to a 5% tail',
    file: 'src/games/indcpa.ts',
    anchor: '    found: tail < ALARM_TAIL,',
    replace: '    found: tail < 0.05 + ALARM_TAIL * 0,',
    owner: UNIT('the alarm rule: 20 of 20 is NOT an advantage found'),
  },
  {
    id: 'M09', what: 'the KDM Fake world encrypts g(K) too',
    file: 'src/games/kdm.ts',
    anchor: "    return scheme.encrypt(k, world === 'real' ? m : zeros(m.length), random);",
    replace: "    return scheme.encrypt(k, world === 'real' || m.length > 0 ? m : zeros(m.length), random);",
    owner: UNIT('the distinguishing version: against E′ the adversary is right in every game'),
  },
  {
    id: 'M10', what: 'the Wilson interval computed with the wrong centre (shown on the page)',
    file: 'src/rng.ts',
    anchor: '  const c = p + (z * z) / (2 * n);',
    replace: '  const c = p + (z * z) / (4 * n);',
    owner: CLAIM('the chosen-plaintext game: every count re-derived from the run'),
  },
  {
    id: 'M11', what: 'the byte map labels a byte too few as nonce (shown on the page)',
    file: 'src/schemes/separating.ts',
    anchor: "    { label: 'nonce (12 bytes, random)', from: 1, to: 1 + NONCE_BYTES },",
    replace: "    { label: 'nonce (12 bytes, random)', from: 1, to: NONCE_BYTES },",
    owner: CLAIM('the envelope: every ciphertext re-decrypted with node:crypto'),
  },
  {
    id: 'M12', what: 'non-zero padding after the key accepted',
    file: 'src/schemes/separating.ts',
    anchor: "    if (c.subarray(1 + KEY_BYTES).some((b) => b !== 0)) return { ok: false, reason: 'padding' };",
    replace: "    if (c.subarray(1 + KEY_BYTES).some((b) => b > 255)) return { ok: false, reason: 'padding' };",
    owner: UNIT('flag 01 with a non-zero padding byte'),
  },
  {
    id: 'M13', what: 'the KDM adversary reads windows one byte late',
    file: 'src/games/kdm.ts',
    anchor: '    const w = reply.slice(at, at + KEY_BYTES);',
    replace: '    const w = reply.slice(at + 1, at + 1 + KEY_BYTES);',
    owner: UNIT('E′: one identity query hands the adversary the key exactly'),
  },
  {
    id: 'M14', what: 'the mauling success rule compares with m instead of m ⊕ Δ',
    file: 'src/games/maul.ts',
    anchor: '  const won = !equal(mauled, c) && opened.ok && equal(opened.m, xor(m, delta));',
    replace: '  const won = !equal(mauled, c) && opened.ok && equal(opened.m, xor(m, delta.map(() => 0)));',
    owner: UNIT('AES-CTR and the XOR pad: XOR Δ into the body'),
  },
  {
    id: 'M15', what: 'negative-claim statement removed from the fixture (§4.1d bite, assertion 3)',
    file: 'src/ui/kdmPanel.ts',
    anchor: "        ? [h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-head' }, 'What passing the chosen-plaintext game does NOT guarantee'), h('p', {}, NEGATIVE_CLAIM))]",
    replace: "        ? [h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-head' }, 'What passing the chosen-plaintext game does NOT guarantee'))]",
    owner: CLAIM('the negative claim: no advantage in IND-CPA and the key leaked, with every check green'),
  },
  {
    id: 'M16', what: 'a check inside the fixture not enforced: the GCM tags (§4.1d bite, assertion 2)',
    file: 'src/ui/kdmPanel.ts',
    anchor: "      { key: 'tags', ok: cpa.checks.tagVerified === cpa.checks.replies - cpa.checks.keyBranch, enforced: true,",
    replace: "      { key: 'tags', ok: cpa.checks.tagVerified === cpa.checks.replies - cpa.checks.keyBranch, enforced: false,",
    owner: CLAIM('the negative claim: no advantage in IND-CPA and the key leaked, with every check green'),
  },
  // Review of 2026-12-31 — K1: the assumptions the argument names.
  {
    id: 'M18', what: 'review K1: E′ "fixed" to skip its key branch for the all-zero key (the 2⁻²⁵⁶ Fake-world term vanishes)',
    file: 'src/schemes/separating.ts',
    anchor: '  if (equal(m, k.raw)) return concat(Uint8Array.of(FLAG_KEY), k.raw, zeros(KEY_PAD_BYTES));',
    replace: '  if (equal(m, k.raw) && m.some((b) => b !== 0)) return concat(Uint8Array.of(FLAG_KEY), k.raw, zeros(KEY_PAD_BYTES));',
    owner: UNIT('K1 the all-zero key'),
  },
  // K2: ciphertext integrity, the forgery column.
  {
    id: 'M19', what: 'review K2: E′ labelled authenticated (integrity "tag")',
    file: 'src/schemes/schemes.ts',
    anchor: "  integrity: 'gcm-branch-only',",
    replace: "  integrity: 'tag',",
    owner: UNIT('K2 E′ is not labelled authenticated'),
  },
  {
    id: 'M20', what: 'review K2: the forger writes E′ envelopes with flag 00, so the tag-free branch is never tried (shown on the page)',
    file: 'src/games/forge.ts',
    anchor: "  if (scheme.id === 'envelope') return concat(Uint8Array.of(FLAG_KEY), random(KEY_BYTES), zeros(KEY_PAD_BYTES));",
    replace: "  if (scheme.id === 'envelope') return concat(Uint8Array.of(FLAG_KEY - 1), random(KEY_BYTES), zeros(KEY_PAD_BYTES));",
    owner: CLAIM('flip a bit: AES-CTR delivers m ⊕ Δ and node:crypto agrees'),
  },
  {
    id: 'M21', what: 'review K2: the forgery column counts rejections as accepted (shown on the page)',
    file: 'src/games/forge.ts',
    anchor: '  return { scheme: scheme.id, forged: toHex(c), accepted: opened.ok, branch: opened.ok ? opened.branch : null };',
    replace: '  return { scheme: scheme.id, forged: toHex(c), accepted: !opened.ok, branch: opened.ok ? opened.branch : null };',
    owner: CLAIM('flip a bit: AES-CTR delivers m ⊕ Δ and node:crypto agrees'),
  },
  {
    id: 'M22', what: 'review K2: the integrity column words E′ as authenticated (shown on the page)',
    file: 'src/schemes/schemes.ts',
    anchor: "  'gcm-branch-only': 'not authenticated as a whole: the flag-00 branch has a GCM tag, but a flag-01 envelope carries no tag and anyone can write one',",
    replace: "  'gcm-branch-only': 'authenticated: the envelope carries a GCM tag',",
    owner: CLAIM('regression (review K2): no sentence on the page calls E′'),
  },
  // K3: the signed estimate and the two-sided alarm.
  {
    id: 'M23', what: 'review K3: the signed difference computed the wrong way round (shown on the page)',
    file: 'src/games/indcpa.ts',
    anchor: '    : run.saidRealInReal / real - run.saidRealInFake / fake;',
    replace: '    : run.saidRealInFake / fake - run.saidRealInReal / real;',
    owner: CLAIM('the chosen-plaintext game: every count re-derived from the run'),
  },
  {
    id: 'M24', what: 'review K3: the alarm made one-sided (only better than chance counts)',
    file: 'src/rng.ts',
    anchor: '  const dev = Math.abs(k - n / 2);',
    replace: '  const dev = k - n / 2;',
    owner: UNIT('K3 the alarm is two-sided'),
  },
  {
    id: 'M17', what: 'gate bite: muted text token darkened below 4.5:1',
    file: 'src/style.css',
    anchor: '--text-dim: #b3bdc8;',
    replace: '--text-dim: #4a525c;',
    owner: A11Y,
  },
];

// Vitest colours its summary even through a pipe, and the colour codes sit between
// "Tests" and the count. Strip them here, before anything parses the output.
const sh = (cmd) => {
  try {
    return { ok: true, out: stripVTControlCharacters(execSync(cmd, { encoding: 'utf8', stdio: 'pipe', env: { ...process.env, CI: '1' }, maxBuffer: 64 << 20 })) };
  } catch (e) {
    return { ok: false, out: stripVTControlCharacters(`${e.stdout ?? ''}${e.stderr ?? ''}`) };
  }
};
const bundleHash = () => {
  const dir = join('dist', 'assets');
  const h = createHash('md5');
  for (const f of readdirSync(dir).sort()) h.update(f).update(readFileSync(join(dir, f)));
  return h.digest('hex');
};
/** Tests actually executed, from the runner's own summary line; 0 means the run proved nothing. */
const testsRan = (out) => {
  const v = /Tests\s+(?:\d+ failed \| )?(\d+) passed/.exec(out) ?? /Tests\s+(\d+) failed/.exec(out);
  const p = /(\d+) passed \(/.exec(out) ?? /(\d+) failed/.exec(out);
  return Number((v ?? p)?.[1] ?? 0);
};
const INFRA = /webServer|ECONNREFUSED|was not able to start|Error: Cannot find module|error TS\d+/;

const wanted = process.argv.slice(2);
const list = wanted.length ? MUTATIONS.filter((m) => wanted.includes(m.id)) : MUTATIONS;

const build0 = sh('npm run build');
if (!build0.ok) throw new Error('baseline build fails; refusing to mutate');
const baseHash = bundleHash();
const ownerBaseline = new Map();
for (const owner of new Set(list.map((m) => m.owner))) {
  const r = sh(owner);
  const n = testsRan(r.out);
  ownerBaseline.set(owner, r.ok && n > 0);
  console.log(`baseline ${r.ok ? 'PASS' : 'FAIL'} (${n} test${n === 1 ? '' : 's'})  ${owner}`);
}

const records = [];
for (const m of list) {
  const src = readFileSync(m.file, 'utf8');
  const count = src.split(m.anchor).length - 1;
  const rec = { id: m.id, what: m.what, file: m.file, owner: m.owner, ownerPassedUnmutated: ownerBaseline.get(m.owner) };
  if (count !== 1) {
    records.push({ ...rec, result: `ANCHOR FOUND ${count} TIMES` });
    console.log(`${m.id} ANCHOR FOUND ${count} TIMES`);
    continue;
  }
  let mutated = src.replace(m.anchor, m.replace);
  if (m.prelude) mutated = mutated.replace(m.prelude.anchor, m.prelude.replace);
  writeFileSync(m.file, mutated);
  try {
    const b = sh('npm run build');
    if (!b.ok) {
      records.push({ ...rec, result: 'DOES NOT BUILD' });
      console.log(`${m.id} DOES NOT BUILD`);
      continue;
    }
    const h = bundleHash();
    const t = sh(m.owner);
    const infra = !t.ok && INFRA.test(t.out);
    const killed = rec.ownerPassedUnmutated && h !== baseHash && !t.ok && !infra;
    const result = killed ? 'KILLED' : infra ? 'INCONCLUSIVE (infrastructure failure)' : h === baseHash ? 'INCONCLUSIVE (bundle unchanged)' : 'SURVIVED';
    const failLine = t.out.split('\n').find((l) => /✘|FAIL|AssertionError|Expected|expect\(/.test(l)) ?? '';
    records.push({ ...rec, bundleHashChanged: h !== baseHash, ownerFailedMutated: !t.ok, result, evidence: failLine.trim().slice(0, 240) });
    console.log(`${m.id} ${result}  ${m.what}`);
  } finally {
    writeFileSync(m.file, src);
  }
}
const restored = sh('npm run build');
const restoredHash = restored.ok ? bundleHash() : 'BUILD FAILED';
const summary = {
  ranAt: new Date().toISOString(),
  baselineBundle: baseHash,
  restoredBundleMatches: restoredHash === baseHash,
  killed: records.filter((r) => r.result === 'KILLED').length,
  total: records.length,
  records,
};
mkdirSync('mutations', { recursive: true });
if (!wanted.length) writeFileSync('mutations/observed.json', JSON.stringify(summary, null, 2) + '\n');
console.log(`\n${summary.killed}/${summary.total} killed; restored bundle matches baseline: ${summary.restoredBundleMatches}`);
if (summary.killed !== summary.total || !summary.restoredBundleMatches) process.exit(1);
