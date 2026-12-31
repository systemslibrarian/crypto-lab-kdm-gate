import { ADVERSARIES, runCpa, summarize, type CpaRun } from '../games/indcpa';
import { KDM_FUNCTIONS, playKdmRecovery, runKdmDistinguish, UNSUPPORTED_TEXT, type KdmRecovery } from '../games/kdm';
import { envelopeSegments } from '../schemes/separating';
import { ENVELOPE } from '../schemes/schemes';
import { fromHex, printable } from '../schemes/bytes';
import { DEFAULT_RANDOM } from '../rng';
import { byteMap, checkList, control, h, panelIntro, rawData, select, selectWrap, threatModel, verdict, type CheckRow } from './dom';
import { cpaReadout, cpaVerdict } from './cpaPanel';

export const NEGATIVE_CLAIM =
  'This scheme showed no advantage in the IND-CPA game you just ran. That says nothing about encrypting its own key — the same scheme hands the key over the moment it does.';
export const FIXTURE_CPA_GAMES = 500;
export const FIXTURE_KDM_GAMES = 100;

const marked = (el: HTMLElement, key: string): HTMLElement => {
  el.setAttribute('data-verdict', key);
  return el;
};

function recoveryView(r: KdmRecovery, idPrefix: string): HTMLElement[] {
  const reply = fromHex(r.reply)!;
  const segs = envelopeSegments(reply).map((s, i) => ({ ...s, tone: reply[0] === 1 && i === 1 ? 'leak' : i === 0 ? 'flag' : 'plain' }));
  const opened = r.intercepted.opened ? printable(fromHex(r.intercepted.opened)!) : null;
  return [
    h(
      'div',
      { class: 'game-cols', role: 'group', 'aria-label': 'The KDM query, challenger and adversary' },
      h(
        'div',
        { class: 'game-col' },
        h('h3', {}, 'Challenger'),
        h('p', {}, 'Holds K. Asked for g = identity, it computes g(K) = K and returns E′_K(K):'),
        byteMap(`${idPrefix}-map`, 'The reply to the KDM query, byte by byte', r.reply, segs),
      ),
      h(
        'div',
        { class: 'game-col' },
        h('h3', {}, 'Adversary'),
        h('p', {}, r.offset === null ? 'Tried every 32-byte window of the reply as a key; none decrypted the reply to itself.' : `Tried 32-byte windows of the reply as keys. The window at byte ${r.offset} decrypts the reply to itself — exactly what an encryption of the key under the key must do. It outputs that window.`),
        h('div', { class: 'field' }, h('span', { class: 'field-label' }, 'Adversary’s answer'), h('code', { class: 'field-value', 'data-field': 'candidate' }, r.candidate ?? 'none')),
        h('div', { class: 'field' }, h('span', { class: 'field-label' }, 'The real key, revealed by the challenger'), h('code', { class: 'field-value', 'data-field': 'key' }, r.key)),
      ),
    ),
    marked(
      r.recovered
        ? verdict('alarm', 'KEY LEAKED — the adversary’s answer equals the real key, byte for byte, after one query.')
        : verdict('pass', 'KEY NOT RECOVERED — this adversary’s answer is not the key.'),
      r.recovered ? 'key-leaked' : 'not-recovered',
    ),
    ...(opened !== null
      ? [h('p', { class: 'help', 'data-field': 'intercepted' }, `With that key the adversary opens the next ordinary message the user sends (a flag-00 envelope it intercepts): “${opened}”.`)]
      : []),
  ];
}

export function renderKdmPanel(root: HTMLElement): void {
  const fn = select('kdm-fn', KDM_FUNCTIONS.map((f) => [f.id, f.label]), 'identity');
  const ask = h('button', { type: 'button', class: 'btn btn-primary', id: 'kdm-ask' }, 'Ask for E′_K(g(K))');
  const out = h('div', { id: 'kdm-out', class: 'output', 'aria-live': 'polite' });
  const both = h('button', { type: 'button', class: 'btn btn-primary', id: 'kdm-both' }, 'Run both games on one scheme');
  const fixture = h('div', { id: 'kdm-fixture', class: 'output', 'aria-live': 'polite' });
  let generation = 0;

  async function onAsk(): Promise<void> {
    const mine = ++generation;
    const choice = KDM_FUNCTIONS.find((f) => f.id === fn.value)!;
    if (!choice.supported) {
      out.replaceChildren(verdict('fail', UNSUPPORTED_TEXT));
      out.querySelector('.verdict')?.setAttribute('data-verdict', 'unsupported');
      return;
    }
    if (choice.id === 'constant') {
      out.replaceChildren(
        verdict('pass', 'AN ORDINARY ENCRYPTION — a constant function ignores K, so this query is just the chosen-plaintext game again. E′ takes its 00 branch: nothing about K is revealed.'),
      );
      out.querySelector('.verdict')?.setAttribute('data-verdict', 'constant');
      return;
    }
    const r = await playKdmRecovery(ENVELOPE, DEFAULT_RANDOM);
    if (mine !== generation) return;
    out.replaceChildren(...recoveryView(r, 'kdm'), rawData('kdm-raw', 'The key, the reply, the adversary’s answer and the intercepted message as data', r));
  }

  async function onBoth(): Promise<void> {
    const mine = ++generation;
    both.disabled = true;
    fixture.setAttribute('aria-busy', 'true');
    fixture.replaceChildren(h('p', { class: 'help', role: 'status' }, `Running ${FIXTURE_CPA_GAMES} chosen-plaintext games and ${FIXTURE_KDM_GAMES} key-dependent games…`));
    const keyguess = ADVERSARIES.find((a) => a.id === 'keyguess')!;
    const cpa: CpaRun = await runCpa({ scheme: ENVELOPE, adversary: keyguess, games: FIXTURE_CPA_GAMES, random: DEFAULT_RANDOM });
    const dist = await runKdmDistinguish(ENVELOPE, FIXTURE_KDM_GAMES, DEFAULT_RANDOM);
    const rec = await playKdmRecovery(ENVELOPE, DEFAULT_RANDOM);
    if (mine !== generation) return;
    both.disabled = false;
    fixture.removeAttribute('aria-busy');
    const s = summarize(cpa);
    const replyOk = (await ENVELOPE.decrypt({ raw: fromHex(rec.key)! }, fromHex(rec.reply)!));
    const checks: CheckRow[] = [
      { key: 'lengths', ok: cpa.checks.rightLength === cpa.checks.replies, enforced: true, text: `Every one of the ${cpa.checks.replies} chosen-plaintext replies was exactly 61 bytes.` },
      { key: 'round-trip', ok: cpa.checks.roundTrips === cpa.checks.replies, enforced: true, text: `The challenger decrypted all ${cpa.checks.replies} of its replies back to what it encrypted.` },
      { key: 'tags', ok: cpa.checks.tagVerified === cpa.checks.replies - cpa.checks.keyBranch, enforced: true, text: 'Every flag-00 reply carried a GCM tag that verified under the key.' },
      { key: 'no-advantage', ok: !s.found, enforced: true, text: `The chosen-plaintext game showed no advantage in ${cpa.games} games.` },
      { key: 'kdm-reply-valid', ok: replyOk.ok && replyOk.m.length === 32 && rec.reply.length === 122, enforced: true, text: 'The key-dependent reply is a well-formed 61-byte envelope that decrypts correctly.' },
    ];
    // Whether each check passed. Whether it was enforced is shown in the list (data-enforced) and asserted by the claims suite.
    const allGreen = checks.every((c) => c.ok);
    const leaked = rec.recovered && dist.wins === dist.games;
    const top = allGreen && !s.found && leaked
      ? verdict('alarm', 'NO ADVANTAGE IN IND-CPA — AND KEY LEAKED')
      : verdict('fail', 'THE FIXTURE DID NOT FORM — see which check failed below.');
    top.setAttribute('data-verdict', allGreen && !s.found && leaked ? 'no-advantage-and-key-leaked' : 'fixture-broken');
    fixture.replaceChildren(
      top,
      h(
        'div',
        { class: 'game-cols' },
        h(
          'section',
          { class: 'game-col', id: 'kdm-fix-cpa', 'aria-labelledby': 'kdm-fix-cpa-title' },
          h('h3', { id: 'kdm-fix-cpa-title' }, 'The chosen-plaintext game'),
          cpaVerdict(cpa),
          cpaReadout('kdm-fix-readout', cpa),
        ),
        h(
          'section',
          { class: 'game-col', id: 'kdm-fix-kdm', 'aria-labelledby': 'kdm-fix-kdm-title' },
          h('h3', { id: 'kdm-fix-kdm-title' }, 'The key-dependent-message game'),
          h('p', { 'data-field': 'kdm-distinguish' }, `Real-or-fake with g = identity: the adversary was right in ${dist.wins} of ${dist.games} games (signed advantage estimate ${(2 * dist.wins / dist.games - 1).toFixed(3)}).`),
          ...recoveryView(rec, 'kdm-fix'),
        ),
      ),
      checkList('kdm-checks', checks, 'The scheme’s own checks in this state'),
      ...(leaked && allGreen
        ? [h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-head' }, 'What passing the chosen-plaintext game does NOT guarantee'), h('p', {}, NEGATIVE_CLAIM))]
        : []),
      rawData('kdm-fix-raw', 'Both runs as data', { cpa, distinguishing: dist, recovery: rec, checks }),
    );
  }

  fn.addEventListener('change', () => void onAsk());
  ask.addEventListener('click', () => void onAsk());
  both.addEventListener('click', () => void onBoth());

  root.replaceChildren(
    panelIntro(
      'The key-dependent-message game',
      'Real systems do end up encrypting their own keys. Boneh, Halevi, Hamburg and Ostrovsky give two examples: a backup system that stores its backup key on the disk and then encrypts and backs up the whole disk, and a disk-encryption utility whose key can land on the disk it encrypts. The chosen-plaintext game never plays this, because its adversary can only ask for messages it can write down — and it cannot write down the key.',
      'The key-dependent-message (KDM) game of Black, Rogaway and Shrimpton changes one rule: the adversary may name a function g, and the challenger encrypts g(K) — a message computed from the key it never sees. Ask for g = identity, and E′ is asked to encrypt K.',
    ),
    h(
      'fieldset',
      { class: 'controls' },
      h('legend', {}, 'One KDM query against E′'),
      control('kdm-fn', 'Function g of the key', selectWrap(fn), 'Identity and constants are built; affine and other functions are listed but not built here.'),
      h('div', { class: 'action-row' }, ask),
    ),
    out,
    h('h3', {}, 'Both games, one scheme'),
    h('p', { class: 'help' }, `One button runs E′ in the chosen-plaintext game (${FIXTURE_CPA_GAMES} games, the key-guess adversary) and in the key-dependent game (${FIXTURE_KDM_GAMES} real-or-fake games, then one key recovery), and lists every check the scheme itself makes.`),
    h('div', { class: 'action-row' }, both),
    fixture,
    threatModel({
      attacker: 'A program that names functions g of the key and reads the replies.',
      access: 'A KDM oracle: Real returns E′_K(g(K)), Fake returns E′_K(0…0). One key; g must give 32 bytes.',
      trusted: 'The challenger’s key and coin; AES-256-GCM; crypto.getRandomValues.',
      success: 'Outputting K itself (recovery), or telling Real from Fake (distinguishing).',
      notShown: 'Cycles between two or more keys (circular security), affine functions, or any KDM-secure scheme — exhibit 06. This exhibit shows E′ failing; it does not show any other scheme passing.',
    }),
  );
  void onAsk();
}
