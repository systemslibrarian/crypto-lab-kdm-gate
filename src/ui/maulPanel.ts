import { playMaul } from '../games/maul';
import { runMatrix, type MatrixRow } from '../games/matrix';
import { ascii, fromHex, printable, toHex, xor } from '../schemes/bytes';
import { INTEGRITY_TEXT, SCHEMES, type SchemeId } from '../schemes/schemes';
import { DEFAULT_RANDOM } from '../rng';
import { control, evidenceRetired, field, h, note, panelIntro, rawData, select, selectWrap, threatModel, toneChip, verdict } from './dom';

export const ORDER = 'PAY ALICE  $00100.00 FROM ACCT 7';
export const FORGED = 'PAY MALLO  $90100.00 FROM ACCT 7';
const pct = (k: number, n: number): string => `${Math.round((100 * k) / n)}%`;

export function renderMaulPanel(root: HTMLElement): void {
  const scheme = select('ml-scheme', [['ctr', SCHEMES.ctr.name], ['gcm', SCHEMES.gcm.name], ['envelope', SCHEMES.envelope.name], ['xorpad', SCHEMES.xorpad.name]], 'ctr');
  const target = h('input', { id: 'ml-target', class: 'mono-input', type: 'text', value: FORGED, maxlength: 32, size: 34, autocomplete: 'off', spellcheck: 'false' }) as HTMLInputElement;
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'ml-run' }, 'Flip the bits and deliver');
  const out = h('div', { id: 'ml-out', class: 'output', 'aria-live': 'polite' });
  const n = select('ml-n', [['100', '100 games per cell'], ['300', '300 games per cell']], '100');
  const tableRun = h('button', { type: 'button', class: 'btn btn-primary', id: 'ml-table-run' }, 'Run every scheme in every game');
  const tableOut = h('div', { id: 'ml-table-out', class: 'output', 'aria-live': 'polite' });
  let generation = 0;

  async function demo(): Promise<void> {
    const mine = ++generation;
    let forged: Uint8Array;
    try {
      if (target.value.length !== 32) throw new RangeError();
      forged = ascii(target.value);
      target.removeAttribute('aria-invalid');
    } catch {
      target.setAttribute('aria-invalid', 'true');
      out.replaceChildren(verdict('fail', 'INPUT REFUSED — the new order must be exactly 32 printable ASCII characters, like the original.'));
      out.querySelector('.verdict')?.setAttribute('data-verdict', 'refused-input');
      return;
    }
    const s = SCHEMES[scheme.value as SchemeId];
    const m = ascii(ORDER);
    const delta = xor(m, forged);
    if (delta.every((b) => b === 0)) {
      target.setAttribute('aria-invalid', 'true');
      out.replaceChildren(verdict('fail', 'INPUT REFUSED — that is the original order: change at least one character.'));
      out.querySelector('.verdict')?.setAttribute('data-verdict', 'refused-input');
      return;
    }
    const g = await playMaul(s, DEFAULT_RANDOM, { m, delta: delta as Uint8Array<ArrayBuffer> });
    if (mine !== generation) return;
    const accepted = g.opened !== null;
    out.replaceChildren(
      field('The order, as the bank’s customer encrypted it (the attacker never sees this)', ORDER, { mono: true }),
      field(`Ciphertext c* sent over the network (${g.c.length / 2} bytes)`, g.c),
      field('Δ = original ⊕ new order (the attacker can compute this: it knows the format and guesses the text)', g.delta),
      field(`c′ = c* with Δ XORed into bytes ${s.bodyOffset}–${s.bodyOffset + 31}`, g.mauled),
      field('What the bank’s decryption returns for c′', accepted ? `“${printable(fromHex(g.opened!)!)}”` : `nothing — rejected (${g.reason})`, { mono: !accepted }),
      g.won
        ? verdict('alarm', `MAULED — the bank decrypted c′ to “${target.value}”. The attacker never learned the key or the plaintext, and ${s.short} accepted the change without a murmur.`)
        : verdict('pass', `REJECTED — ${s.short}’s tag check refused c′. Changing any ciphertext byte makes it fail, so a related message cannot be delivered.`),
      rawData('ml-raw', 'The key, the order, Δ, both ciphertexts and the decryption as data', g),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', g.won ? 'mauled' : 'rejected');
  }

  function cell(id: string, ok: boolean, text: string): HTMLElement {
    return h('td', { 'data-cell': id, 'data-ok': String(ok) }, toneChip(ok ? 'optimal' : 'alarm', text, id));
  }

  function rowOf(r: MatrixRow): HTMLElement {
    const s = SCHEMES[r.scheme];
    return h(
      'tr',
      { 'data-scheme': r.scheme },
      h('th', { scope: 'row' }, s.short),
      cell('cpa', !r.cpa.found, `${r.cpa.found ? 'advantage found' : 'no advantage observed'}: ${r.cpa.wins} of ${r.cpa.games} right`),
      cell('maul', r.maul.wins === 0, `${r.maul.wins === 0 ? 'not mauled' : 'mauled'}: ${r.maul.wins} of ${r.maul.games} (${pct(r.maul.wins, r.maul.games)})`),
      cell('kdm', r.kdm.recovered === 0, `${r.kdm.recovered === 0 ? 'key not read' : 'key leaked'}: ${r.kdm.recovered} of ${r.kdm.games}`),
      cell('forge', r.forge.accepted === 0, `${r.forge.accepted === 0 ? 'no forgery accepted' : 'forged without the key'}: ${r.forge.accepted} of ${r.forge.games} accepted`),
      h('td', { 'data-cell': 'integrity', 'data-integrity': s.integrity }, INTEGRITY_TEXT[s.integrity]),
    );
  }

  async function table(): Promise<void> {
    const mine = ++generation;
    tableRun.disabled = true;
    const games = Number(n.value);
    const body = h('tbody', {});
    tableOut.setAttribute('aria-busy', 'true');
    tableOut.replaceChildren(h('p', { class: 'help', role: 'status' }, `Running ${games} games per cell…`));
    const rows = await runMatrix(games, DEFAULT_RANDOM, (r) => {
      if (mine === generation) body.append(rowOf(r));
    });
    tableRun.disabled = false;
    if (mine !== generation) return;
    tableOut.removeAttribute('aria-busy');
    tableOut.replaceChildren(
      h(
        'div',
        { class: 'table-wrap', role: 'region', 'aria-label': 'Every scheme in every game', tabindex: '0' },
        h(
          'table',
          { class: 'compare-table', id: 'ml-table' },
          h('caption', {}, `Four schemes, four experiments, ${games} real runs in every cell. ✓ means the adversary failed; ⚠ means it succeeded. The last column says what the scheme’s decryption checks, by construction.`),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Scheme'), h('th', { scope: 'col' }, 'Chosen-plaintext (repeat test)'), h('th', { scope: 'col' }, 'Mauling (XOR a Δ in)'), h('th', { scope: 'col' }, 'KDM (read the key from E_K(K))'), h('th', { scope: 'col' }, 'Forgery (written without the key)'), h('th', { scope: 'col' }, 'Ciphertext integrity'))),
          body,
        ),
      ),
      h('p', { class: 'help', id: 'ml-table-help' }, 'Read across each row: passing one game predicts nothing about the next. AES-CTR passes the chosen-plaintext game and is mauled. E′ resists the flip — the flip lands in its GCM branch, whose tag refuses it — yet E′ is not authenticated as a whole: every flag-01 envelope written without the key is accepted, and it leaks its key. AES-GCM fails none of these four experiments, which shows only that these four adversaries failed; in particular “key not read” is not a KDM-security guarantee for AES-GCM — this adversary reads a key only from E′’s flag-01 branch, and nothing on this page proves AES-GCM secure for key-dependent messages. The XOR pad fails the first two outright; its key-dependent reply is all zeros, so this adversary reads nothing there — but one chosen-plaintext query of 0…0 already returns the key.'),
      rawData('ml-table-raw', 'The table as data', rows),
    );
  }

  scheme.addEventListener('change', () => void demo());
  run.addEventListener('click', () => void demo());
  target.addEventListener('change', () => {
    const shown = out.querySelector<HTMLElement>('#ml-raw pre')?.textContent;
    const forged = shown ? (JSON.parse(shown) as { m: string; delta: string }) : null;
    const same = forged !== null && target.value.length === 32 && /^[\x20-\x7e]*$/.test(target.value) && toHex(xor(ascii(ORDER), ascii(target.value))) === forged.delta;
    if (out.querySelector('.verdict') && !same) out.replaceChildren(evidenceRetired('The new order changed, so the last delivery no longer matches it. Press “Flip the bits and deliver”.'));
  });
  tableRun.addEventListener('click', () => void table());

  root.replaceChildren(
    panelIntro(
      'Flip a bit',
      'The chosen-plaintext game asks whether an eavesdropper can learn anything. It says nothing about an attacker who changes a ciphertext on its way. Non-malleability (Dolev, Dwork and Naor: STOC 1991, journal version 2000) is the property that an attacker cannot turn a ciphertext into one of a related message without knowing the message.',
      'Counter mode encrypts by XORing a keystream into the message, so XORing Δ into the ciphertext XORs Δ into the message — the attacker changes “ALICE” to “MALLO” and the amount, blind. AES-GCM adds a tag over the ciphertext, and the same flip is refused. Try each scheme.',
    ),
    h(
      'fieldset',
      { class: 'controls' },
      h('legend', {}, 'Change a payment order you cannot read'),
      control('ml-scheme', 'Scheme the bank uses', selectWrap(scheme)),
      control('ml-target', 'The order the attacker wants delivered (32 characters)', target, `The original is “${ORDER}”. The attacker knows the format, not the key.`),
      h('div', { class: 'action-row' }, run),
    ),
    out,
    h('h3', {}, 'Four experiments, four schemes'),
    h('p', { class: 'help' }, 'Each property is its own game, and passing one says nothing about the next. This table plays all of them against every scheme in this lab, each cell a fresh run with fresh keys — including a forger who writes ciphertexts without the key, which is where E′’s tag-free branch shows.'),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'The table'), control('ml-n', 'Games per cell', selectWrap(n)), h('div', { class: 'action-row' }, tableRun)),
    tableOut,
    note('caveat', 'The mauling experiment here is one fixed relation — the new message is the old one XOR Δ — not the full simulation-based definition of non-malleability. A scheme that resists it has resisted this attack. AES-GCM’s guarantee comes from its tag: ciphertext integrity together with chosen-plaintext security gives security against chosen-ciphertext attacks (Bellare and Namprempre, 2000).'),
    threatModel({
      attacker: 'Someone on the network who can change bytes of a ciphertext before it is delivered.',
      access: 'One ciphertext c* of a message it does not know but whose format it can guess; the decryption result for the c′ it delivers.',
      trusted: 'The key; AES-256 in CTR and GCM via WebCrypto; crypto.getRandomValues.',
      success: 'The receiver accepts c′ ≠ c* and decrypts it to exactly m ⊕ Δ.',
      notShown: 'Non-malleability in full (other relations, simulation), chosen-ciphertext attacks, replay or reordering of whole ciphertexts. E′ resisting this flip does not make it integrity-protected: exhibit 02 notes that anyone can write a flag-01 envelope.',
    }),
  );
  void demo();
}
