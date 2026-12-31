import { handle } from '../schemes/aesgcm';
import { ascii, KEY_BYTES, MSG_BYTES, toHex, zeros, type Bytes } from '../schemes/bytes';
import { ENVELOPE } from '../schemes/schemes';
import { DEFAULT_RANDOM, randomBit } from '../rng';
import type { World } from '../games/indcpa';
import { control, h, note, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';

const MAX_QUERIES = 3;
const MESSAGES: [string, string][] = [
  ['text', 'the text “Meet at the north door at nine.”'],
  ['zeros', 'thirty-two zero bytes'],
  ['random', 'a fresh random message'],
];
const TEXT = 'Meet at the north door at nine. ';

interface Game {
  key: Bytes;
  world: World;
  queries: { m: string; c: string }[];
  done: boolean;
}

function messageOf(id: string): Bytes {
  if (id === 'text') return ascii(TEXT);
  if (id === 'zeros') return zeros(MSG_BYTES);
  return DEFAULT_RANDOM(MSG_BYTES);
}

export function renderGamePanel(root: HTMLElement): void {
  let game: Game;
  let played = 0;
  let right = 0;
  const msg = select('gm-msg', MESSAGES, 'text');
  const ask = h('button', { type: 'button', class: 'btn btn-primary', id: 'gm-ask' }, 'Ask the challenger to encrypt it');
  const sayReal = h('button', { type: 'button', class: 'btn btn-ghost', id: 'gm-real' }, 'I say: Real');
  const sayFake = h('button', { type: 'button', class: 'btn btn-ghost', id: 'gm-fake' }, 'I say: Fake');
  const fresh = h('button', { type: 'button', class: 'btn btn-ghost', id: 'gm-new' }, 'New game');
  // role="list" is set only while the list has items: an empty role="list" fails aria-required-children.
  const replies = h('ol', { class: 'reply-list', id: 'gm-replies', 'aria-label': 'The challenger’s replies' });
  const out = h('div', { id: 'gm-out', 'aria-live': 'polite' });
  const score = h('p', { class: 'help', id: 'gm-score', role: 'status' });

  function newGame(): void {
    game = { key: DEFAULT_RANDOM(KEY_BYTES), world: randomBit(DEFAULT_RANDOM) === 1 ? 'real' : 'fake', queries: [], done: false };
    replies.replaceChildren();
    replies.removeAttribute('role');
    out.replaceChildren(h('p', { class: 'help' }, `A new key and a new hidden world are drawn. Ask for up to ${MAX_QUERIES} encryptions, then decide.`));
    ask.disabled = false;
    sayReal.disabled = true;
    sayFake.disabled = true;
  }

  async function onAsk(): Promise<void> {
    if (game.done || game.queries.length >= MAX_QUERIES) return;
    const m = messageOf(msg.value);
    const c = await ENVELOPE.encrypt(handle(game.key), game.world === 'real' ? m : zeros(MSG_BYTES), DEFAULT_RANDOM);
    game.queries.push({ m: toHex(m), c: toHex(c) });
    replies.setAttribute('role', 'list');
    replies.append(
      h(
        'li',
        { class: 'reply', 'data-query': String(game.queries.length) },
        h('span', { class: 'reply-head' }, `You asked for ${MESSAGES.find(([v]) => v === msg.value)![1]}. The challenger returned ${c.length} bytes:`),
        h('code', { class: 'reply-hex' }, toHex(c)),
      ),
    );
    ask.disabled = game.queries.length >= MAX_QUERIES;
    sayReal.disabled = false;
    sayFake.disabled = false;
  }

  function onGuess(guess: World): void {
    if (game.done || game.queries.length === 0) return;
    game.done = true;
    played++;
    const won = guess === game.world;
    if (won) right++;
    ask.disabled = true;
    sayReal.disabled = true;
    sayFake.disabled = true;
    out.replaceChildren(
      verdict(won ? 'pass' : 'fail', won ? `RIGHT — this game was ${game.world === 'real' ? 'Real' : 'Fake'}.` : `WRONG — this game was ${game.world === 'real' ? 'Real' : 'Fake'}.`),
      h(
        'p',
        { class: 'help' },
        game.world === 'real'
          ? 'In the Real world every reply encrypted the message you asked for.'
          : 'In the Fake world every reply encrypted thirty-two zero bytes, whatever you asked for.',
        ' Nothing in the bytes told you which: a fresh nonce makes every reply look new, and without the key the GCM part looks random either way.',
      ),
      rawData('gm-raw', 'This game, revealed: the key, the world and each reply', { key: toHex(game.key), world: game.world, queries: game.queries }),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', won ? 'right' : 'wrong');
    score.textContent = `Games played: ${played}. Right: ${right}. Guessing would be right about half the time; a scheme that passes this game leaves you no better than that.`;
  }

  ask.addEventListener('click', () => void onAsk());
  sayReal.addEventListener('click', () => onGuess('real'));
  sayFake.addEventListener('click', () => onGuess('fake'));
  fresh.addEventListener('click', newGame);

  root.replaceChildren(
    panelIntro(
      'What a game is',
      'When cryptographers call an encryption scheme “secure”, they mean it wins a particular game. A challenger holds a secret key. An adversary — anyone, with any strategy — may ask the challenger questions the game allows, and then must answer one question about a hidden choice. The scheme is secure in that game if no adversary does noticeably better than guessing.',
      'Change the game and you change what “secure” means. This lab plays the standard chosen-plaintext game, then a game where the adversary may ask the challenger to encrypt its own key — and a scheme passes the first and hands over its key in the second.',
    ),
    h(
      'div',
      { class: 'game-cols', role: 'group', 'aria-label': 'The chosen-plaintext game, step by step' },
      h(
        'div',
        { class: 'game-col' },
        h('h3', {}, 'Challenger'),
        h('ol', { class: 'plain-list' },
          h('li', {}, 'Draws a random 32-byte key K, and secretly flips a coin: Real or Fake.'),
          h('li', {}, 'For each message M the adversary sends: in Real, returns an encryption of M; in Fake, an encryption of 32 zero bytes.'),
          h('li', {}, 'At the end, checks the adversary’s answer against the coin.'),
        ),
      ),
      h(
        'div',
        { class: 'game-col' },
        h('h3', {}, 'Adversary (you)'),
        h('ol', { class: 'plain-list' },
          h('li', {}, 'Never sees K or the coin.'),
          h('li', {}, 'May ask for the encryption of any 32-byte message it can write down.'),
          h('li', {}, 'Answers: Real or Fake. Its advantage is how much better than a coin flip it does.'),
        ),
      ),
    ),
    h('h3', {}, 'Play one game yourself'),
    h(
      'fieldset',
      { class: 'controls' },
      h('legend', {}, 'You are the adversary'),
      control('gm-msg', 'Message to ask for', selectWrap(msg)),
      h('div', { class: 'action-row input-row' }, ask, sayReal, sayFake, fresh),
    ),
    replies,
    out,
    score,
    note('info', 'This is the chosen-plaintext game (IND-CPA) in the real-or-zero form of Black, Rogaway and Shrimpton. Hidden Bit plays guessing games like this one in depth: ', h('a', { href: 'https://systemslibrarian.github.io/crypto-lab-hidden-bit/' }, 'Hidden Bit'), '.'),
    threatModel({
      attacker: 'You: you choose which messages to ask for and when to answer.',
      access: 'Up to three encryptions per game, under the challenger’s key, of messages you choose.',
      trusted: 'The challenger’s key and coin; AES-256-GCM inside the envelope; crypto.getRandomValues.',
      success: 'Answering Real or Fake correctly noticeably more often than half the time, over many games.',
      notShown: 'A handful of games by hand measures nothing; exhibit 03 runs thousands with written adversaries and an interval.',
    }),
  );
  newGame();
}
