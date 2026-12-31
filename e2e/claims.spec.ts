import { createCipheriv, createDecipheriv } from 'node:crypto';
import { expect, test, type Page } from '@playwright/test';
import { boot } from './gate';

/**
 * The claims suite (§4.1b): what the page SAYS, re-derived here by separate
 * code. Every exhibit publishes its evidence as JSON. This file re-decrypts
 * every ciphertext with node:crypto (OpenSSL's AES-256-GCM and AES-256-CTR),
 * recounts every tally from the published games, and recomputes the Wilson
 * interval with its own formula.
 */
const buf = (hex: string): Buffer => Buffer.from(hex, 'hex');
const ascii = (hex: string): string => buf(hex).toString('latin1');
/** node:crypto GCM open: the plaintext hex, or null when the tag fails. */
function gcmOpen(keyHex: string, nonce: Buffer, body: Buffer): string | null {
  const d = createDecipheriv('aes-256-gcm', buf(keyHex), nonce);
  d.setAuthTag(body.subarray(body.length - 16));
  try {
    return Buffer.concat([d.update(body.subarray(0, body.length - 16)), d.final()]).toString('hex');
  } catch {
    return null;
  }
}
/** E′ decryption, written here from the definition. */
function envelopeOpen(keyHex: string, cHex: string): string | null {
  const c = buf(cHex);
  if (c.length !== 61) return null;
  if (c[0] === 1) return c.subarray(33).every((b) => b === 0) ? c.subarray(1, 33).toString('hex') : null;
  if (c[0] !== 0) return null;
  return gcmOpen(keyHex, c.subarray(1, 13), c.subarray(13));
}
function wilson(k: number, n: number): [number, number] {
  const z = 1.96;
  const p = k / n;
  const centre = (p + (z * z) / (2 * n)) / (1 + (z * z) / n);
  const half = (z / (1 + (z * z) / n)) * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n));
  return [Math.max(0, centre - half), Math.min(1, centre + half)];
}
const pct = (x: number): string => `${(100 * x).toFixed(1)}%`;
async function raw<T>(page: Page, id: string): Promise<T> {
  return JSON.parse((await page.locator(`#${id} pre`).textContent()) ?? 'null') as T;
}
async function openTab(page: Page, name: RegExp): Promise<void> {
  await page.getByRole('tab', { name }).click();
  await expect(page.getByRole('tab', { name })).toHaveAttribute('aria-selected', 'true');
}

type Run = { games: number; wins: number; realGames: number; saidRealInReal: number; saidRealInFake: number; completed: boolean; checks: { replies: number; roundTrips: number; rightLength: number; tagVerified: number; keyBranch: number }; first: { world: 'real' | 'fake'; guess: 0 | 1; won: boolean; key: string; queries: { m: string; c: string }[] } };

test.describe('displayed claims', () => {
  test('the envelope: every ciphertext re-decrypted with node:crypto, byte map and flags checked, malformed ciphertexts rejected by name', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /The envelope/);
    type Data = { key: string; m: string; c: string; decrypted: string; branch: string; segments: { from: number; to: number; label: string }[] };
    // A text message: flag 00, node:crypto opens the GCM part to the same 32 bytes.
    await expect(page.locator('#ev-out .verdict[data-verdict="gcm-branch"]')).toBeVisible();
    let d = await raw<Data>(page, 'ev-raw');
    expect(ascii(d.m)).toBe('Meet at the north door at nine. ');
    expect(d.c.length).toBe(122);
    expect(d.c.slice(0, 2)).toBe('00');
    expect(envelopeOpen(d.key, d.c)).toBe(d.m);
    expect(d.decrypted).toBe(d.m);
    await expect(page.locator('#ev-map li')).toHaveCount(4);
    const hexes = await page.locator('#ev-map .seg-hex').allTextContents();
    expect(hexes.join('')).toBe(d.c);
    expect(hexes.map((x) => x.length / 2)).toEqual([1, 12, 32, 16]);
    await expect(page.locator('#ev-key')).toHaveText(d.key);
    // The key itself: 01 ‖ K ‖ 0^28, read back without any decryption.
    await page.locator('#ev-preset').selectOption('key');
    await expect(page.locator('#ev-out .verdict[data-verdict="key-branch"]')).toBeVisible();
    d = await raw<Data>(page, 'ev-raw');
    expect(d.m).toBe(d.key);
    expect(d.c).toBe(`01${d.key}${'00'.repeat(28)}`);
    expect((await page.locator('#ev-map .seg-hex').allTextContents()).map((x) => x.length / 2)).toEqual([1, 32, 28]);
    await expect(page.locator('#ev-out .verdict[data-verdict="round-trip"]')).toBeVisible();
    // Fail-closed, each rule named: tag, flag, padding, length, not hex.
    await page.locator('#ev-preset').selectOption('random');
    await expect(page.locator('#ev-out .verdict[data-verdict="gcm-branch"]')).toBeVisible();
    const c = (await raw<Data>(page, 'ev-raw')).c;
    const flip = (hex: string, at: number, v: string) => hex.slice(0, 2 * at) + v + hex.slice(2 * at + 2);
    const tamper: [string, string, string][] = [
      [flip(c, 20, c.slice(40, 42) === 'aa' ? 'bb' : 'aa'), 'rejected-tag', 'the AES-GCM tag does not verify'],
      [flip(c, 0, '02'), 'rejected-flag', 'the first byte must be 00'],
      [`01${'11'.repeat(32)}${'00'.repeat(27)}05`, 'rejected-padding', 'padding bytes must all be 00'],
      [c.slice(0, 120), 'rejected-length', 'exactly 61 bytes'],
      ['xyz', 'rejected-hex', 'not hexadecimal'],
      [c, 'accepted-gcm', 'ACCEPTED'],
      [`01${'11'.repeat(32)}${'00'.repeat(28)}`, 'accepted-key', 'no key was needed'],
    ];
    for (const [hex, verdict, text] of tamper) {
      await page.locator('#ev-ct').fill(hex);
      await page.locator('#ev-dec').click();
      await expect(page.locator(`#ev-dec-out .verdict[data-verdict="${verdict}"]`), verdict).toContainText(text);
    }
    await page.locator('#ev-msg').fill('abcd');
    await page.locator('#ev-run').click();
    await expect(page.locator('#ev-out .verdict[data-verdict="refused-input"]')).toBeVisible();
  });

  test('the chosen-plaintext game: every count re-derived from the run, the first game re-decrypted with node:crypto', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /The chosen-plaintext game/);
    await expect(page.locator('#cpa-out .verdict[data-verdict="no-advantage"]')).toBeVisible({ timeout: 60_000 });
    const r = await raw<Run>(page, 'cpa-raw');
    expect(r.games).toBe(1000);
    expect(r.completed).toBe(true);
    // The key-guess adversary never sees flag 01, so it says Fake every time and wins exactly the Fake games.
    expect(r.saidRealInReal + r.saidRealInFake).toBe(0);
    expect(r.wins).toBe(r.games - r.realGames);
    expect(r.checks).toEqual({ replies: 1000, roundTrips: 1000, rightLength: 1000, tagVerified: 1000, keyBranch: 0 });
    // The first game, re-decrypted outside the page: Real replies hold the message asked, Fake replies hold zeros.
    const q = r.first.queries[0];
    expect(envelopeOpen(r.first.key, q.c)).toBe(r.first.world === 'real' ? q.m : '00'.repeat(32));
    expect(r.first.won).toBe((r.first.guess === 1) === (r.first.world === 'real'));
    // The readout, recomputed.
    const [lo, hi] = wilson(r.wins, r.games);
    await expect(page.locator('#cpa-readout [data-field="games"]')).toHaveText('1000');
    await expect(page.locator('#cpa-readout [data-field="wins"]')).toHaveText(String(r.wins));
    await expect(page.locator('#cpa-readout [data-field="rate"]')).toHaveText(`${pct(r.wins / r.games)} (${pct(lo)} to ${pct(hi)})`);
    // Review K3: the signed difference, re-derived from the run's own counts.
    const diff = (x: Run) => x.saidRealInReal / x.realGames - x.saidRealInFake / (x.games - x.realGames);
    const sgn = (v: number) => `${v >= 0 ? '+' : '−'}${Math.abs(v).toFixed(3)} (size ${Math.abs(v).toFixed(3)})`;
    await expect(page.locator('#cpa-readout [data-field="difference"]')).toHaveText(sgn(diff(r)));
    await expect(page.locator('#cpa-readout dt').filter({ hasText: 'Signed advantage estimate' })).toHaveCount(1);
    await expect(page.locator('#cpa-stats-notes')).toContainText('alarm is two-sided');
    await expect(page.locator('#cpa-stats-notes')).toContainText('runs × 10⁻⁶');
    // Review K1: the argument names its assumptions.
    const steps = page.locator('#cpa-argument-steps li');
    await expect(steps).toHaveCount(4);
    await expect(steps.nth(1)).toContainText('q(q − 1)/2⁹⁷');
    await expect(steps.nth(2)).toContainText('adaptive');
    await expect(steps.nth(2)).toContainText('that figure alone is not the bound');
    await expect(steps.nth(3)).toContainText('the key itself is 0…0');
    // The broken control: the repeat test against the XOR pad wins every game.
    await page.locator('#cpa-scheme').selectOption('xorpad');
    await expect(page.locator('#cpa-out .evidence-retired')).toBeVisible();
    await page.locator('#cpa-adv').selectOption('repeat');
    await page.locator('#cpa-n').fill('200');
    await page.locator('#cpa-run').click();
    await expect(page.locator('#cpa-out .verdict[data-verdict="advantage"]')).toBeVisible({ timeout: 60_000 });
    const x = await raw<Run>(page, 'cpa-raw');
    expect(x.wins).toBe(200);
    // Right every time: Pr[Real | Real] = 1, Pr[Real | Fake] = 0 → +1.
    expect(diff(x)).toBe(1);
    await expect(page.locator('#cpa-readout [data-field="difference"]')).toHaveText(sgn(1));
    const [m, zero] = x.first.queries;
    expect(zero.m).toBe('00'.repeat(32));
    // XOR pad: Fake replies are both K; Real replies are M ⊕ K and K.
    const xor = (a: string, b: string) => Buffer.from(buf(a).map((v, i) => v ^ buf(b)[i])).toString('hex');
    expect(zero.c).toBe(x.first.key);
    expect(m.c).toBe(x.first.world === 'real' ? xor(m.m, x.first.key) : x.first.key);
    // Fewer than 100 games: the warning is shown beside the interval.
    await page.locator('#cpa-n').fill('40');
    await page.locator('#cpa-run').click();
    await expect(page.locator('#cpa-few')).toContainText('fewer than 100');
    // No-op guard: re-selecting the same value keeps the result; a real change retires it.
    await page.locator('#cpa-scheme').selectOption('xorpad');
    await page.locator('#cpa-scheme').dispatchEvent('change');
    await expect(page.locator('#cpa-out .verdict')).toHaveCount(1);
    await page.locator('#cpa-n').fill('0');
    await page.locator('#cpa-run').click();
    await expect(page.locator('#cpa-out .verdict[data-verdict="refused-input"]')).toBeVisible();
  });

  test('the key-dependent game: the key read from the reply equals the real key, and node:crypto opens the intercepted message with it', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /The key-dependent game/);
    type Data = { key: string; reply: string; offset: number; candidate: string; recovered: boolean; intercepted: { secret: string; c: string; opened: string } };
    for (let i = 0; i < 2; i++) {
      if (i) await page.locator('#kdm-ask').click();
      await expect(page.locator('#kdm-out .verdict[data-verdict="key-leaked"]')).toBeVisible();
      const d = await raw<Data>(page, 'kdm-raw');
      expect(d.reply).toBe(`01${d.key}${'00'.repeat(28)}`);
      expect(d.candidate).toBe(d.key);
      expect(d.offset).toBe(1);
      // The intercepted message is an ordinary flag-00 envelope; node:crypto opens it with the stolen key.
      expect(d.intercepted.c.slice(0, 2)).toBe('00');
      expect(ascii(envelopeOpen(d.candidate, d.intercepted.c)!)).toBe('Board vote moved to Friday, 9am.');
      await expect(page.locator('#kdm-out [data-field="candidate"]')).toHaveText(d.key);
      await expect(page.locator('#kdm-out [data-field="intercepted"]')).toContainText('Board vote moved to Friday, 9am.');
    }
    // Unsupported functions are listed and refused, never replaced.
    for (const fn of ['affine', 'hash']) {
      await page.locator('#kdm-fn').selectOption(fn);
      await expect(page.locator('#kdm-out .verdict[data-verdict="unsupported"]')).toContainText('UNSUPPORTED — this lab builds the identity and constant functions only');
    }
    await page.locator('#kdm-fn').selectOption('constant');
    await expect(page.locator('#kdm-out .verdict[data-verdict="constant"]')).toBeVisible();
  });

  test('the negative claim: no advantage in IND-CPA and the key leaked, with every check green', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /The key-dependent game/);
    await page.locator('#kdm-both').click();
    const out = page.locator('#kdm-fixture');
    // 1. Reached.
    await expect(out.locator('.verdict[data-verdict="no-advantage-and-key-leaked"]')).toHaveText(/NO ADVANTAGE IN IND-CPA — AND KEY LEAKED/, { timeout: 60_000 });
    // 2. Every check the scheme makes is enforced and green, and the IND-CPA verdict reads no advantage, N shown.
    const keys = await out.locator('#kdm-checks [data-check]').evaluateAll((n) => n.map((e) => `${(e as HTMLElement).dataset.check}:${(e as HTMLElement).dataset.ok}`));
    expect(keys).toEqual(['lengths:true', 'round-trip:true', 'tags:true', 'no-advantage:true', 'kdm-reply-valid:true']);
    await expect(out.locator('[data-enforced="false"]')).toHaveCount(0);
    const cpaVerdict = out.locator('#kdm-fix-cpa .verdict[data-verdict="no-advantage"]');
    await expect(cpaVerdict).toContainText('NO ADVANTAGE OBSERVED IN THIS GAME');
    await expect(cpaVerdict).toContainText('of 500 right');
    type Data = { cpa: Run; distinguishing: { games: number; wins: number }; recovery: { key: string; reply: string; candidate: string; recovered: boolean } };
    const d = await raw<Data>(page, 'kdm-fix-raw');
    expect(d.cpa.games).toBe(500);
    expect(d.cpa.wins).toBe(d.cpa.games - d.cpa.realGames);
    expect(d.cpa.checks.tagVerified).toBe(d.cpa.checks.replies);
    expect(d.distinguishing).toEqual({ games: 100, wins: 100, realGames: expect.any(Number) });
    expect(d.recovery.reply).toBe(`01${d.recovery.key}${'00'.repeat(28)}`);
    expect(d.recovery.candidate).toBe(d.recovery.key);
    await expect(out.locator('#kdm-fix-kdm .verdict[data-verdict="key-leaked"]')).toBeVisible();
    // 3. The limitation is stated, visibly, in this state.
    const claim = out.locator('.negative-claim[data-claim="negative"]');
    await expect(claim).toBeVisible();
    await expect(claim).toContainText('This scheme showed no advantage in the IND-CPA game you just ran. That says nothing about encrypting its own key — the same scheme hands the key over the moment it does.');
  });

  test('flip a bit: AES-CTR delivers m ⊕ Δ and node:crypto agrees; AES-GCM refuses; every table cell re-derived', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Flip a bit/);
    type Data = { key: string; m: string; delta: string; c: string; mauled: string; opened: string | null; reason: string | null; won: boolean };
    await expect(page.locator('#ml-out .verdict[data-verdict="mauled"]')).toBeVisible();
    let d = await raw<Data>(page, 'ml-raw');
    expect(ascii(d.m)).toBe('PAY ALICE  $00100.00 FROM ACCT 7');
    // node:crypto AES-256-CTR: c* decrypts to the order, c′ to the forged order.
    const ctr = (hex: string) => {
      const c = buf(hex);
      const dec = createDecipheriv('aes-256-ctr', buf(d.key), c.subarray(0, 16));
      return Buffer.concat([dec.update(c.subarray(16)), dec.final()]).toString('latin1');
    };
    expect(ctr(d.c)).toBe('PAY ALICE  $00100.00 FROM ACCT 7');
    expect(ctr(d.mauled)).toBe('PAY MALLO  $90100.00 FROM ACCT 7');
    expect(ascii(d.opened!)).toBe('PAY MALLO  $90100.00 FROM ACCT 7');
    for (const [scheme, nonceLen] of [['gcm', 12], ['envelope', 13]] as const) {
      await page.locator('#ml-scheme').selectOption(scheme);
      await expect(page.locator('#ml-out .verdict[data-verdict="rejected"]')).toBeVisible();
      d = await raw<Data>(page, 'ml-raw');
      expect(d.reason).toBe('tag');
      const body = (hex: string) => buf(hex).subarray(nonceLen);
      const nonce = (hex: string) => buf(hex).subarray(nonceLen - 12, nonceLen);
      expect(ascii(gcmOpen(d.key, nonce(d.c), body(d.c))!)).toBe('PAY ALICE  $00100.00 FROM ACCT 7');
      expect(gcmOpen(d.key, nonce(d.mauled), body(d.mauled))).toBeNull();
    }
    // A sanity route for the test's own GCM: encrypt-then-open with node:crypto.
    const e = createCipheriv('aes-256-gcm', Buffer.alloc(32, 1), Buffer.alloc(12, 2));
    const sealed = Buffer.concat([e.update(Buffer.from('x')), e.final(), e.getAuthTag()]);
    expect(gcmOpen('01'.repeat(32), Buffer.alloc(12, 2), sealed)).toBe('78');
    // The table: four schemes, three games, every cell from the published counts.
    await page.locator('#ml-table-run').click();
    await expect(page.locator('#ml-table tbody tr')).toHaveCount(4, { timeout: 60_000 });
    type Row = { scheme: string; cpa: { games: number; wins: number; found: boolean }; maul: { games: number; wins: number }; kdm: { games: number; recovered: number }; forge: { games: number; accepted: number } };
    const rows = await raw<Row[]>(page, 'ml-table-raw');
    const by = Object.fromEntries(rows.map((r) => [r.scheme, r]));
    for (const s of ['envelope', 'gcm', 'ctr']) {
      // The repeat test always says Real against a randomized scheme: it wins exactly the Real games, about half.
      expect(by[s].cpa.found, s).toBe(false);
      expect(by[s].kdm.recovered === by[s].kdm.games, s).toBe(s === 'envelope');
    }
    expect(by.xorpad.cpa).toEqual({ games: 100, wins: 100, found: true });
    expect([by.envelope.maul.wins, by.gcm.maul.wins, by.ctr.maul.wins, by.xorpad.maul.wins]).toEqual([0, 0, 100, 100]);
    expect([by.envelope.kdm.recovered, by.gcm.kdm.recovered, by.ctr.kdm.recovered, by.xorpad.kdm.recovered]).toEqual([100, 0, 0, 0]);
    for (const r of rows) {
      const tr = page.locator(`#ml-table tr[data-scheme="${r.scheme}"]`);
      await expect(tr.locator('[data-cell="cpa"]')).toHaveAttribute('data-ok', String(!r.cpa.found));
      await expect(tr.locator('[data-cell="maul"]')).toContainText(`${r.maul.wins} of ${r.maul.games}`);
      await expect(tr.locator('[data-cell="kdm"]')).toContainText(`${r.kdm.recovered} of ${r.kdm.games}`);
      await expect(tr.locator('[data-cell="forge"]')).toContainText(`${r.forge.accepted} of ${r.forge.games} accepted`);
      await expect(tr.locator('[data-cell="forge"]')).toHaveAttribute('data-ok', String(r.forge.accepted === 0));
    }
    // Review K2: key-less forgeries. E′'s is 01 ‖ 32 bytes ‖ 28 zeros, which D′ accepts with no key; a
    // random 60-byte GCM ciphertext needs a 2⁻¹²⁸ tag; CTR and the XOR pad accept anything of their length.
    expect([by.envelope.forge.accepted, by.gcm.forge.accepted, by.ctr.forge.accepted, by.xorpad.forge.accepted]).toEqual([100, 0, 100, 100]);
    const env = page.locator('#ml-table tr[data-scheme="envelope"]');
    await expect(env.locator('[data-cell="forge"]')).toContainText('forged without the key');
    await expect(env.locator('[data-cell="integrity"]')).toHaveText(/^not authenticated as a whole/);
    await expect(page.locator('#ml-table tr[data-scheme="gcm"] [data-cell="integrity"]')).toHaveText(/^authenticated/);
    await expect(page.locator('#ml-table-help')).toContainText('is not a KDM-security guarantee for AES-GCM');
  });

  test('regression (review K2): no sentence on the page calls E′ or its envelope authenticated without saying it is not', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Flip a bit/);
    await page.locator('#ml-table-run').click();
    await expect(page.locator('#ml-table tbody tr')).toHaveCount(4, { timeout: 60_000 });
    // Every text block on the page, hidden panels included. A table cell is read with its row's header,
    // so a cell in E′'s row counts as a statement about E′; blocks are split into sentences at . ! ?
    const units = await page.locator('main').evaluate((m) => {
      const out: string[] = [];
      for (const el of m.querySelectorAll('p, li, dd, dt, caption, option, label, h2, h3, legend, .verdict')) out.push(el.textContent ?? '');
      for (const td of m.querySelectorAll('td')) out.push(`${td.closest('tr')?.querySelector('th')?.textContent ?? ''} — ${td.textContent ?? ''}`);
      return out;
    });
    const sentences = units.flatMap((u) => u.split(/(?<=[.!?])\s+/)).filter((x) => /(E′|envelope)/.test(x) && /authenticat/i.test(x));
    expect(sentences.length).toBeGreaterThan(0);
    for (const x of sentences) {
      expect(x, x).toMatch(/not authenticated|unauthenticated|no tag|00 branch/i);
    }
    // The decrypt-what-you-type exhibit: a flag-01 envelope with no key behind it is accepted and labelled tag-free.
    await openTab(page, /The envelope/);
    await page.locator('#ev-ct').fill('01' + 'ab'.repeat(32) + '00'.repeat(28));
    await page.locator('#ev-dec').click();
    await expect(page.locator('#ev-dec-out .verdict')).toContainText('no key was needed to read this');
  });
});
