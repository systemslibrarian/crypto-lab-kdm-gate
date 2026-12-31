import { handle } from '../schemes/aesgcm';
import { ascii, fromHex, KEY_BYTES, MSG_BYTES, toHex, printable, type Bytes } from '../schemes/bytes';
import { ENVELOPE_BYTES, envelopeDecrypt, envelopeEncrypt, envelopeSegments, REJECTION_TEXT } from '../schemes/separating';
import { DEFAULT_RANDOM } from '../rng';
import { byteMap, control, field, h, note, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';

const TEXT = 'Meet at the north door at nine. ';

export function renderEnvelopePanel(root: HTMLElement): void {
  let key: Bytes = DEFAULT_RANDOM(KEY_BYTES);
  const keyOut = h('code', { class: 'field-value', id: 'ev-key' });
  const newKey = h('button', { type: 'button', class: 'btn btn-ghost', id: 'ev-newkey' }, 'Draw a new key');
  const preset = select('ev-preset', [['text', 'A text message'], ['random', 'A random message'], ['key', 'The key itself']], 'text');
  const msg = h('input', { id: 'ev-msg', class: 'mono-input', type: 'text', autocomplete: 'off', spellcheck: 'false', size: 66 }) as HTMLInputElement;
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'ev-run' }, 'Encrypt with E′');
  const out = h('div', { id: 'ev-out', class: 'output', 'aria-live': 'polite' });
  const ct = h('textarea', { id: 'ev-ct', class: 'msg-input mono-input', rows: 3, spellcheck: 'false', autocomplete: 'off' }) as HTMLTextAreaElement;
  const dec = h('button', { type: 'button', class: 'btn btn-ghost', id: 'ev-dec' }, 'Decrypt this ciphertext');
  const decOut = h('div', { id: 'ev-dec-out', 'aria-live': 'polite' });

  function fillPreset(): void {
    const m = preset.value === 'key' ? key : preset.value === 'random' ? DEFAULT_RANDOM(MSG_BYTES) : ascii(TEXT);
    msg.value = toHex(m);
  }

  async function encrypt(): Promise<void> {
    const m = fromHex(msg.value);
    if (!m || m.length !== MSG_BYTES) {
      msg.setAttribute('aria-invalid', 'true');
      out.replaceChildren(verdict('fail', `INPUT REFUSED — E′ encrypts exactly ${MSG_BYTES} bytes: type 64 hexadecimal digits.`));
      out.querySelector('.verdict')?.setAttribute('data-verdict', 'refused-input');
      return;
    }
    msg.removeAttribute('aria-invalid');
    const k = handle(key);
    const c = await envelopeEncrypt(k, m, DEFAULT_RANDOM);
    const d = await envelopeDecrypt(k, c);
    const keyBranch = c[0] === 1;
    const roundTrip = d.ok && toHex(d.m) === toHex(m);
    const segs = envelopeSegments(c).map((s, i) => ({ ...s, tone: keyBranch && i === 1 ? 'leak' : i === 0 ? 'flag' : 'plain' }));
    ct.value = toHex(c);
    decOut.replaceChildren();
    out.replaceChildren(
      h('p', { class: 'help' }, `The ciphertext is ${c.length} bytes. Every byte, labelled:`),
      byteMap('ev-map', 'The envelope, byte by byte', toHex(c), segs),
      keyBranch
        ? verdict('alarm', 'THE KEY IS IN THE CIPHERTEXT — the message was the key, so E′ took its 01 branch and wrote the key out in clear. Anyone holding this ciphertext holds the key.')
        : verdict('pass', 'ENCRYPTED — flag 00: a random nonce, AES-256-GCM of the message, and a tag. Without the key these 61 bytes reveal nothing useful.'),
      field('D′(c), decrypting with the key', d.ok ? `${toHex(d.m)}  (“${printable(d.m)}”)` : 'rejected'),
      roundTrip
        ? verdict('pass', `ROUND TRIP — D′(E′(m)) = m, byte for byte (${keyBranch ? 'key branch: bytes 1–32 read back' : 'GCM branch: the tag verified'}).`)
        : verdict('fail', 'ROUND TRIP FAILED.'),
      rawData('ev-raw', 'The key, the message, the ciphertext and its byte map as data', { key: toHex(key), m: toHex(m), c: toHex(c), segments: segs, decrypted: d.ok ? toHex(d.m) : null, branch: d.ok ? d.branch : null }),
    );
    const vs = out.querySelectorAll('.verdict');
    vs[0]?.setAttribute('data-verdict', keyBranch ? 'key-branch' : 'gcm-branch');
    vs[1]?.setAttribute('data-verdict', roundTrip ? 'round-trip' : 'round-trip-failed');
  }

  async function decryptTyped(): Promise<void> {
    const c = fromHex(ct.value.replace(/\s+/g, ''));
    if (!c) {
      ct.setAttribute('aria-invalid', 'true');
      decOut.replaceChildren(verdict('fail', 'REJECTED — that is not hexadecimal.'));
      decOut.querySelector('.verdict')?.setAttribute('data-verdict', 'rejected-hex');
      return;
    }
    ct.removeAttribute('aria-invalid');
    const d = await envelopeDecrypt(handle(key), c);
    decOut.replaceChildren(
      d.ok
        ? verdict(d.branch === 'key' ? 'alarm' : 'pass', `ACCEPTED (${d.branch === 'key' ? 'flag 01 — no key was needed to read this' : 'flag 00 — the GCM tag verified'}): ${toHex(d.m)}`)
        : verdict('fail', REJECTION_TEXT[d.reason]),
    );
    decOut.querySelector('.verdict')?.setAttribute('data-verdict', d.ok ? `accepted-${d.branch}` : `rejected-${d.reason}`);
  }

  function showKey(): void {
    keyOut.textContent = toHex(key);
  }
  newKey.addEventListener('click', () => {
    key = DEFAULT_RANDOM(KEY_BYTES);
    showKey();
    if (preset.value === 'key') fillPreset();
    void encrypt();
  });
  preset.addEventListener('change', () => {
    fillPreset();
    void encrypt();
  });
  run.addEventListener('click', () => void encrypt());
  dec.addEventListener('click', () => void decryptTyped());

  root.replaceChildren(
    panelIntro(
      'The envelope',
      'Here is a scheme built to fail one game and pass another. Call it E′. For any ordinary message it is AES-256-GCM — a standard authenticated cipher — behind a flag byte: a random nonce, the encrypted message and a tag. But it checks one thing first — whether the message is the key itself. If it is, E′ writes the key out in clear, with no tag. So E′ as a whole is not authenticated: only its flag-00 branch is.',
      'That rule is deliberately silly. Black, Rogaway and Shrimpton (2002) gave this construction to make a point: a scheme can be secure in the standard game and still fall apart the moment it encrypts its own key. Every ciphertext is exactly 61 bytes either way, so the length gives nothing away.',
    ),
    h(
      'fieldset',
      { class: 'controls' },
      h('legend', {}, 'Key and message (32 bytes each, shown as hexadecimal)'),
      h('div', { class: 'field' }, h('span', { class: 'field-label' }, 'The key K (drawn in this browser, never stored)'), keyOut),
      h('div', { class: 'action-row' }, newKey),
      control('ev-preset', 'Start from', selectWrap(preset)),
      control('ev-msg', 'Message m (64 hex digits)', msg, 'Edit it freely. Choose “The key itself” to see the other branch.'),
      h('div', { class: 'action-row' }, run),
    ),
    out,
    h('h3', {}, 'Decrypt a ciphertext you type'),
    h('p', { class: 'help' }, `D′ accepts exactly ${ENVELOPE_BYTES} bytes with flag 00 and a valid GCM tag, or flag 01 followed by 32 bytes and 28 zero bytes. Change a byte and see which rule refuses it.`),
    h('div', { class: 'tamper' }, control('ev-ct', 'Ciphertext (hex)', ct), h('div', { class: 'action-row' }, dec), decOut),
    note('caveat', 'Artificial on purpose: no real scheme should contain the 01 branch. This is how a separation is shown — by building a scheme that meets one definition and visibly fails the other. Note too that anyone can write a flag-01 envelope without the key; D′ will accept it. That is a missing integrity check, a third property the chosen-plaintext game does not measure.'),
    threatModel({
      attacker: 'Nobody yet: this exhibit only shows the scheme. Exhibits 03 and 04 put adversaries in front of it.',
      access: 'The page shows the key so you can check every byte; an adversary would see only ciphertexts.',
      trusted: 'AES-256-GCM via WebCrypto (checked against NIST test vectors in the unit tests); crypto.getRandomValues for keys and nonces.',
      success: 'Not applicable here.',
      notShown: 'That E′ wins the chosen-plaintext game (exhibit 03) or loses the key-dependent one (exhibit 04).',
    }),
  );
  showKey();
  fillPreset();
  void encrypt();
}
