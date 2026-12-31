import { ADVERSARIES, summarize, type CpaRun } from '../games/indcpa';
import type { CpaRequest } from '../games/cpa.worker';
import { SCHEMES, type SchemeId } from '../schemes/schemes';
import { ALARM_TAIL, FEW_GAMES } from '../rng';
import { control, evidenceRetired, h, note, numberInput, panelIntro, rawData, readNumber, select, selectWrap, threatModel, verdict } from './dom';

export const MAX_GAMES = 20_000;
const BUDGET_MS = 60_000;
export const pct = (x: number): string => `${(100 * x).toFixed(1)}%`;
export const signed = (x: number): string => `${x >= 0 ? '+' : '−'}${Math.abs(x).toFixed(3)}`;

/** The run's numbers, every one from the run. Shared by exhibits 03 and 04. */
export function cpaReadout(id: string, run: CpaRun): HTMLElement {
  const s = summarize(run);
  return h(
    'dl',
    { class: 'readout', id },
    h('dt', {}, 'Games played (N)'), h('dd', { 'data-field': 'games' }, String(run.games)),
    h('dt', {}, 'Encryption queries answered'), h('dd', { 'data-field': 'queries' }, String(run.checks.replies)),
    h('dt', {}, 'Games the adversary got right'), h('dd', { 'data-field': 'wins' }, String(run.wins)),
    h('dt', {}, 'Success rate, 95% Wilson interval'), h('dd', { 'data-field': 'rate' }, `${pct(s.rate)} (${pct(s.interval.lo)} to ${pct(s.interval.hi)})`),
    h('dt', {}, 'Signed advantage estimate, 2 × rate − 1, with interval'), h('dd', { 'data-field': 'advantage' }, `${signed(s.advantage)} (${signed(s.advantageInterval.lo)} to ${signed(s.advantageInterval.hi)})`),
    h('dt', {}, 'Pr[says Real | Real] − Pr[says Real | Fake], this run (signed; its size is |…|)'), h('dd', { 'data-field': 'difference' }, s.difference === null ? 'not defined: one world never came up' : `${signed(s.difference)} (size ${Math.abs(s.difference).toFixed(3)})`),
    h('dt', {}, 'Said Real: in Real games / in Fake games'), h('dd', { 'data-field': 'said-real' }, `${run.saidRealInReal} of ${run.realGames} / ${run.saidRealInFake} of ${run.games - run.realGames}`),
    h('dt', {}, 'Chance a coin-flipper lands this far from half'), h('dd', { 'data-field': 'tail' }, s.tail < 1e-12 ? 'below 10⁻¹²' : s.tail.toPrecision(3)),
  );
}

export function cpaVerdict(run: CpaRun): HTMLElement {
  const s = summarize(run);
  const v = s.found
    ? verdict('fail', `ADVANTAGE FOUND — ${run.wins} of ${run.games} games right: no adversary without an advantage lands that far from half (chance below one in a million).`)
    : verdict('pass', `NO ADVANTAGE OBSERVED IN THIS GAME — ${run.wins} of ${run.games} right, within what coin-flipping gives. This is a measurement of one adversary, not a proof.`);
  v.setAttribute('data-verdict', s.found ? 'advantage' : 'no-advantage');
  return v;
}

export function renderCpaPanel(root: HTMLElement): void {
  const scheme = select('cpa-scheme', [['envelope', SCHEMES.envelope.name], ['xorpad', `${SCHEMES.xorpad.name} — a broken control`]], 'envelope');
  const adversary = select('cpa-adv', ADVERSARIES.map((a) => [a.id, a.name]), 'keyguess');
  const games = numberInput('cpa-n', '1000', 8);
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'cpa-run' }, 'Run the games');
  const stop = h('button', { type: 'button', class: 'btn btn-ghost', id: 'cpa-stop', disabled: true }, 'Stop');
  const progress = h('p', { class: 'help', id: 'cpa-progress', role: 'status', 'aria-live': 'polite' });
  const out = h('div', { id: 'cpa-out', class: 'output', 'aria-live': 'polite' });
  let worker: Worker | null = null;
  let generation = 0;

  function halt(): void {
    worker?.terminate();
    worker = null;
    run.disabled = false;
    stop.disabled = true;
  }

  function start(): void {
    const n = readNumber(games, 1, MAX_GAMES, true);
    if (n === null) {
      out.replaceChildren(verdict('fail', `INPUT REFUSED — N must be a whole number from 1 to ${MAX_GAMES.toLocaleString('en-US')}.`));
      out.querySelector('.verdict')?.setAttribute('data-verdict', 'refused-input');
      return;
    }
    halt();
    const mine = ++generation;
    run.disabled = true;
    stop.disabled = false;
    progress.textContent = `Running ${n} games…`;
    out.setAttribute('aria-busy', 'true');
    worker = new Worker(new URL('../games/cpa.worker.ts', import.meta.url), { type: 'module' });
    worker.onmessage = (e: MessageEvent<{ type: string; done?: number; run?: CpaRun; message?: string }>) => {
      if (mine !== generation) return;
      if (e.data.type === 'progress') {
        progress.textContent = `${e.data.done} of ${n} games played…`;
        return;
      }
      halt();
      out.removeAttribute('aria-busy');
      if (e.data.type === 'error') {
        progress.textContent = '';
        out.replaceChildren(verdict('fail', `THE RUN FAILED — ${e.data.message}`));
        return;
      }
      const r = e.data.run!;
      if (!r.completed) {
        progress.textContent = '';
        out.replaceChildren(verdict('alarm', `NOT FINISHED WITHIN THE BUDGET — ${r.games} of ${r.requested} games were played in ${BUDGET_MS / 1000} seconds. No result is reported for an unfinished run.`));
        out.querySelector('.verdict')?.setAttribute('data-verdict', 'incomplete');
        return;
      }
      progress.textContent = `Finished: ${r.games} games.`;
      shown = current();
      const s = summarize(r);
      out.replaceChildren(
        cpaVerdict(r),
        ...(s.fewGames ? [note('caveat', `Only ${r.games} games: fewer than ${FEW_GAMES}, so the interval below is wide. Read it, not the point estimate.`)] : []),
        cpaReadout('cpa-readout', r),
        h('p', { class: 'help' }, `The challenger also decrypted each of its own ${r.checks.replies} replies: ${r.checks.roundTrips} round-tripped, ${r.checks.rightLength} had the scheme’s length, and the key branch fired ${r.checks.keyBranch} times.`),
        rawData('cpa-raw', 'The run as data, with the first game’s key and every query', r),
      );
      out.querySelector('.callout-caveat')?.setAttribute('id', 'cpa-few');
    };
    worker.onerror = () => {
      if (mine !== generation) return;
      halt();
      out.replaceChildren(verdict('fail', 'THE RUN FAILED — the worker could not start.'));
    };
    const request: CpaRequest = { scheme: scheme.value as SchemeId, adversary: adversary.value, games: n, budgetMs: BUDGET_MS };
    worker.postMessage(request);
  }

  // The controls a shown result was produced with. Re-selecting the same value is a no-op.
  let shown: string | null = null;
  const current = (): string => `${scheme.value}|${adversary.value}|${games.value.trim()}`;
  const retire = (): void => {
    if (!out.querySelector('.verdict') || current() === shown) return;
    shown = null;
    halt();
    generation++;
    progress.textContent = '';
    out.replaceChildren(evidenceRetired('The scheme, adversary or N changed, so the last result no longer matches the controls. Press “Run the games” for a new one.'));
  };
  for (const s of [scheme, adversary]) s.addEventListener('change', retire);
  games.addEventListener('change', retire);
  run.addEventListener('click', start);
  stop.addEventListener('click', () => {
    generation++;
    halt();
    progress.textContent = 'Stopped. No result is reported for a stopped run.';
    out.replaceChildren();
  });

  root.replaceChildren(
    panelIntro(
      'The chosen-plaintext game',
      'Now let written adversaries play the game of exhibit 01 thousands of times against E′. Each game draws a new key and a new hidden world. An adversary may ask for encryptions of messages it chooses, then says Real or Fake. If it is right much more often than half the time, it has an advantage.',
      'Watch what each adversary can and cannot do. The key-guess adversary asks for the encryption of a random 32-byte guess, hoping it is the key: that is the only way to make E′ take its leaky branch from inside this game.',
    ),
    h(
      'div',
      { class: 'side-by-side' },
      h(
        'div',
        {},
        h(
          'fieldset',
          { class: 'controls' },
          h('legend', {}, 'The experiment'),
          control('cpa-scheme', 'Scheme', selectWrap(scheme)),
          control('cpa-adv', 'Adversary', selectWrap(adversary)),
          control('cpa-n', `Games N (1 to ${MAX_GAMES.toLocaleString('en-US')})`, games, `Fewer than ${FEW_GAMES} games shows a warning. A run longer than ${BUDGET_MS / 1000} seconds stops and reports nothing.`),
          h('div', { class: 'action-row input-row' }, run, stop),
        ),
        progress,
        out,
      ),
      h(
        'aside',
        { class: 'argument', 'aria-labelledby': 'cpa-argument-title' },
        h('h3', { id: 'cpa-argument-title' }, 'Why E′ passes this game (the argument, not a measurement)'),
        h('p', {}, 'Black, Rogaway and Shrimpton (§2) give E′ in one line and call it “similarly secure”; they print no proof. What follows is this lab’s sketch, and every step rests on an assumption, named.'),
        h('ol', { class: 'argument-steps', id: 'cpa-argument-steps' },
          h('li', {}, 'Until the 01 branch fires, every reply is 00 followed by an ordinary AES-256-GCM ciphertext, the same length in both worlds. So the adversary’s advantage is at most AES-GCM’s own chosen-plaintext advantage plus the chance that the branch fires.'),
          h('li', {}, 'AES-GCM’s own advantage is small only if AES behaves as a good block cipher and the 96-bit nonces never repeat: two replies under one nonce show whether their messages were equal (the unit tests force it, and the repeat test then wins every game). With q random nonces the chance of a repeat is at most q(q − 1)/2⁹⁷ — about 2⁻⁵⁷ for q = 2²⁰.'),
          h('li', {}, 'In the Real world the branch fires only if some query equals K. Queries may be adaptive — chosen after seeing replies made with K — so the bound is the chance of recovering the key from AES-GCM ciphertexts, which AES-GCM’s security keeps negligible. A guesser that ignores the replies hits with q guesses at most q · 2⁻²⁵⁶ (2⁸⁰ guesses: 2⁻¹⁷⁶); that figure alone is not the bound for an adversary that reads them.'),
          h('li', {}, 'In the Fake world the challenger encrypts 0…0, so the branch also fires if the key itself is 0…0: probability 2⁻²⁵⁶ for each key drawn. (The unit tests show it with that key.)'),
        ),
        h('p', {}, 'The game does not forbid asking for K. Nothing needs to: the adversary simply never knows it. The measured result on the left is “no advantage observed in N games”, never “secure”.'),
      ),
    ),
    note('info', `How the verdict is decided: ADVANTAGE FOUND only when the number of right answers is so far from half that a coin-flipping adversary would land there less than once in a million runs (two-sided exact binomial tail below ${ALARM_TAIL}). The 95% interval is shown, but it is not the verdict: at 95% an adversary with no advantage would trip a false alarm in one run in twenty.`),
    note('info', h('span', { id: 'cpa-stats-notes' }, 'Reading the numbers. The advantage shown is a signed estimate from one sample. Black, Rogaway and Shrimpton define the advantage as the signed difference Pr[says Real | Real] − Pr[says Real | Fake]; many textbooks use its absolute value. An adversary that is reliably wrong has a large negative estimate, and flipping its answer makes it a winner — which is why the alarm is two-sided: far below half counts as well as far above. Each run is one test at the one-in-a-million level; rerun the same adversary many times and the chance that some run alarms by luck grows with the number of runs (about runs × 10⁻⁶). Choosing N after peeking would change those odds too, so the page never stops a run on what it has seen: a stopped or unfinished run reports nothing.')),
    threatModel({
      attacker: 'A program that chooses messages to encrypt and outputs Real or Fake: the three adversaries listed.',
      access: 'An encryption oracle under the challenger’s key (Real: E′_K(M); Fake: E′_K(0…0)). No decryption oracle.',
      trusted: 'The challenger’s key and coin, AES-256-GCM, crypto.getRandomValues.',
      success: 'Being right noticeably more often than half the time over N games.',
      notShown: 'That NO adversary has an advantage — that is the argument beside the results, which rests on AES-GCM. Nor anything about messages that depend on the key (exhibit 04) or about changing ciphertexts (exhibit 05).',
    }),
  );
  start();
}
