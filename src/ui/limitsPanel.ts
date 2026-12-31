import { h, note, panelIntro } from './dom';

export function renderLimitsPanel(root: HTMLElement): void {
  const item = (title: string, ...body: (string | HTMLElement)[]): HTMLElement => h('li', { class: 'step' }, h('p', { class: 'step-head' }, h('strong', {}, title)), ...body.map((b) => (typeof b === 'string' ? h('p', {}, b) : b)));
  root.replaceChildren(
    panelIntro(
      'What is not here',
      'This lab shows one separation with one key: a scheme that passes the chosen-plaintext game and fails the key-dependent one. Several close relatives need constructions of their own, and are named here rather than built.',
    ),
    h(
      'ul',
      { class: 'steps', role: 'list', id: 'limits-list' },
      item(
        'Circular security (two or more keys)',
        'An encryption cycle of length two is E_K1(K2) together with E_K2(K1); longer cycles chain more keys. Black, Rogaway and Shrimpton define KDM security for a vector of keys, and Camenisch and Lysyanskaya defined circular security for their anonymous credentials. A cycle needs its own multi-key construction and game: the one-key separation on this page does not give a two-key one automatically, because E′ only leaks when the message is the very key it is encrypted under.',
        'Boneh, Halevi, Hamburg and Ostrovsky (CRYPTO 2008) built the first public-key scheme proven circular-secure — indeed KDM-secure for affine functions of the keys — from the Decision Diffie–Hellman assumption, without random oracles. That construction is not built here.',
      ),
      item(
        'Selective opening',
        'An adversary sees many ciphertexts, then demands that some of them be opened — the messages and the randomness used — and asks what that says about the rest. Bellare, Hofheinz and Yilek (EUROCRYPT 2009) gave the simulation-based definition this needs and built schemes from lossy encryption. Guessing the unopened messages is not by itself a failure: the messages may be correlated, so the question is whether the adversary learns more than a simulator would. That takes its own game.',
      ),
      item(
        'KDM-secure constructions',
        'Black, Rogaway and Shrimpton also gave a scheme that is KDM-secure in the random-oracle model. This lab builds none: it shows the failure, not the cure.',
      ),
      item(
        'Affine and other functions of the key',
        'The KDM oracle here accepts the identity and constant functions only. Affine functions (K ⊕ Δ, or affine maps over a group, the class Boneh–Halevi–Hamburg–Ostrovsky handle) are marked in the code as an extension point and refused on the page; so is every other function.',
      ),
      item(
        'Lossy encryption',
        'Named as the tool behind selective-opening security; not built.',
      ),
    ),
    note('danger', 'Not production software — a teaching demo. E′ is broken on purpose. The other schemes are the browser’s AES through WebCrypto, used here as specimens: nothing on this page is a recommendation for how to store or encrypt keys.'),
    note('info', 'What every result on this page is: a measurement of named adversaries against real code, with the number of games shown. A “no advantage observed” is never a proof that no adversary has one; the arguments for that rest on AES and are stated in words beside the numbers.'),
  );
}
