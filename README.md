# KDM Gate

**Key-dependent messages · a scheme that passes IND-CPA and leaks its key**

Browser-based key-dependent-message security — the chosen-plaintext game and the key-dependent-message game side by side against one envelope over real AES-256-GCM, with the key read straight out of a 61-byte ciphertext, a bit flip that AES-CTR accepts and AES-GCM refuses, and a Python Challenge that recovers the key

## What It Is

"Secure" always means secure in a game. In the standard chosen-plaintext game (IND-CPA) an adversary may ask for the encryption of any message it can write down — but it can never write down the key. Black, Rogaway and Shrimpton (SAC 2002) defined a stronger game, key-dependent-message (KDM) security, in which the adversary may ask for the encryption of a function of the key, and showed that IND-CPA does not imply it.

This lab builds their separating example as a fixed-length envelope E′ over real AES-256-GCM (WebCrypto). Keys and messages are 32 bytes; every ciphertext is 61 bytes:

- `m ≠ K`: `0x00 ‖ nonce (12) ‖ AES-256-GCM_K(nonce, m) (32) ‖ tag (16)`
- `m = K`: `0x01 ‖ K (32) ‖ 0x00 × 28`

Decryption: flag `01` returns bytes 1–32 (the 28 padding bytes must be zero — this lab parses strictly); flag `00` GCM-decrypts; any other flag or any other length is rejected. The second branch is **artificial on purpose**: that is how a separation is shown — a scheme built to meet one definition and visibly fail another.

Both games run live against the real code. The chosen-plaintext game is played thousands of times by written adversaries and reported as "no advantage observed in N games" with a Wilson 95% interval, beside the argument for why E′ passes. Black, Rogaway and Shrimpton give E′ in one line and print no proof; the page's sketch names its assumptions: until the flag-01 branch fires every reply is an ordinary AES-GCM ciphertext, so the advantage is at most AES-GCM's own (which needs AES to behave as a good block cipher and the q random 96-bit nonces never to repeat — at most q(q − 1)/2⁹⁷), plus the chance that an adaptive adversary submits K (bounded by key recovery from AES-GCM, not just by one blind 2⁻²⁵⁶ guess), plus 2⁻²⁵⁶ for the all-zero key, under which the Fake world's 0…0 is the key itself. The advantage is shown as a signed estimate (BRS define it as the signed difference; many texts use its absolute value) and the alarm is two-sided. The KDM game asks for `E′_K(K)` once, and the key is read straight out of the ciphertext.

The roadmap adds non-malleability: a bit-flipping attack that AES-256-CTR (no tag) accepts and AES-256-GCM refuses, and a table of four schemes against four experiments — chosen-plaintext, mauling, key recovery and a forger writing ciphertexts without the key — each cell a real run. The forgery column is where E′ shows it is **not authenticated as a whole**: only its flag-00 branch carries a tag, and every flag-01 envelope written without the key is accepted.

What is real: AES-256-GCM and AES-256-CTR through WebCrypto (checked against NIST vectors longer than one block), the envelope, every game, every adversary, every key, nonce and coin from `crypto.getRandomValues`. What is modelled: the challenger and the adversaries are code on one page. **Not production software — a teaching demo.**

Byte encodings: keys, messages, nonces, ciphertexts and tags are raw bytes, shown as lowercase hexadecimal, two digits per byte, in order, with no length prefixes. The envelope's flag is one byte (`00` or `01`); GCM uses a 96-bit nonce, no associated data and a 128-bit tag, laid out ciphertext then tag. AES-CTR here is a random 16-byte initial counter block followed by the ciphertext, with the low 64 bits counting. Every ASCII message is its bytes, one per character.

## Exhibits

1. **What a game is** — the chosen-plaintext game as challenger and adversary columns; play it yourself against E′ (ask for up to three encryptions, then say Real or Fake).
2. **The envelope** — E′ with every byte labelled; decryption shown for both flags; type a ciphertext and see which rule rejects it (length, flag, padding, tag).
3. **The chosen-plaintext game** — three written adversaries (coin flip, repeat test, key guess) play up to 20,000 games in a cancellable worker with a 60-second budget; N, wins, Wilson interval, the signed advantage estimate and Pr[Real | Real] − Pr[Real | Fake], and a two-sided one-in-a-million alarm rule, beside the separation argument with its assumptions. The XOR pad is offered as a broken control.
4. **The key-dependent game** — ask for `E′_K(g(K))` with g = identity: the adversary finds the window that decrypts the reply to itself and outputs K, then opens the next message it intercepts. The negative-claim fixture runs both games on one scheme.
5. **Flip a bit** — change "PAY ALICE" to "PAY MALLO" in a ciphertext you cannot read: AES-CTR delivers it, AES-GCM and E′ refuse it; then four schemes × four experiments, each cell a real run, with each scheme's ciphertext integrity stated (E′: not authenticated as a whole).
6. **What is not here** — circular security, selective opening, KDM-secure constructions, affine KDM functions and lossy encryption, named with sources.
7. **Challenge** — `def recover(oracle) -> bytes:` in Python: one KDM query, four encryptions, recover the key.

## When to Use It

- To see that a security definition is a game, and that passing one game says nothing about a situation it never plays.
- To see exactly how a separation is built, byte by byte, and why it is artificial.
- To see why AES-GCM's tag matters when AES-CTR would pass the same chosen-plaintext game.
- **Do NOT** read "no advantage observed" as "secure": it is a measurement of named adversaries, and the argument beside it is what carries the claim.
- **Do NOT** use E′, the XOR pad or unauthenticated AES-CTR for anything.

## Live Demo

https://systemslibrarian.github.io/crypto-lab-kdm-gate/

## What Can Go Wrong

A scheme can pass the standard chosen-plaintext game and hand over its key the moment it encrypts it. Systems do encrypt their own keys — Boneh, Halevi, Hamburg and Ostrovsky give a backup system that encrypts a disk holding its own backup key, and a disk-encryption key that can land on the disk it encrypts. A proof in the chosen-plaintext game says nothing about either.

## Real-World Usage

- Black, Rogaway and Shrimpton (2002) defined KDM security for symmetric and public-key encryption, showed that IND-CPA does not imply it, and gave a KDM-secure scheme in the random-oracle model.
- Camenisch and Lysyanskaya (2001) used circular security in an anonymous credential system to discourage users from sharing their keys.
- Boneh, Halevi, Hamburg and Ostrovsky (2008) built the first public-key scheme proven circular-secure without random oracles, from Decision Diffie–Hellman, for affine functions of the keys.

## How to Run Locally

```bash
npm ci
npm run dev          # http://localhost:5173/crypto-lab-kdm-gate/
npm test             # unit tests (Vitest)
npm run test:e2e:all # accessibility gate + claims suite (Playwright, builds first)
npm run test:python  # native Python kit and shared fixtures
npm run test:mutations
npm run test:student-mutations
```

## Build & Verify

- **Unit tests (Vitest): 51 tests in 6 files** — AES-256-GCM test cases 15 and 16 and SP 800-38A F.5.5 CTR-AES256 through WebCrypto (every vector longer than one block); E′ for 1,000 seeded messages against node:crypto's AES-256-GCM, E′_K(K) = `01 ‖ K ‖ 0^28`, fresh nonces, the byte map; every fail-closed path (length, flag, padding, tag, input sizes, strict hex); the four schemes against node:crypto; the IND-CPA game without an M ≠ K guard, the repeat test and key-guess adversaries, the stop rule; the Wilson interval and the fair-coin tail by hand, the alarm rule; KDM recovery and distinguishing, unsupported functions refused; the mauling experiment; from the review of 2026-12-31, the supplied-key teaching fixture, the all-zero key and a forced GCM nonce repeat (K1), E′'s integrity label, a key-less flag-01 forgery and the forgery column (K2), the signed difference by hand and the two-sided alarm (K3); the Challenge game, its fail-closed paths and shared fixtures; the default random source; the reading list.
- **Native Python kit: 15 tests** (on Python 3 and 3.14) — the kit's own pure-Python AES-256 and AES-256-GCM against NIST vectors, every reply of six of the page's games rebuilt byte for byte, the worked program, control and starter, the 92-byte draw, an oracle with `kdm` and `encrypt` and nothing else in a separate process, caught misuse, answers sent as on the page, async programs, exit, the 4-second limit and the `run_game.py` command.
- **Claims suite (Playwright): 21 tests** — six displayed-claim tests that re-derive the page from the evidence each exhibit publishes (every envelope re-decrypted with node:crypto and every rejection rule named; every chosen-plaintext count recounted, the first game re-decrypted, the Wilson interval and the signed difference recomputed and the argument's four assumptions shown; the KDM reply, the recovered key and the intercepted message opened with node:crypto; the negative-claim fixture; the mauled order re-decrypted with node:crypto AES-CTR and refused by node:crypto AES-GCM, every table cell re-derived including the key-less forgeries; a regression that no sentence or table cell calls E′ authenticated), the reading section, and fourteen Challenge tests (identity, exact runs 1, 0, 1, fail-closed paths, lifecycle, sharing, timeouts and accessibility states).
- **Maintenance controls: 12 tests** on the workflow, pinning and provenance, run before every build.
- **Mutation ledgers: 37 of 37 killed** — 24 in `scripts/mutate.mjs` (the flag omitted, the m = K branch encrypting, the KDM game comparing a different key, an unknown flag tried as GCM, a fixed nonce, Δ at the wrong offset, a Fake world that encrypts the message, a 5% alarm rule, a KDM Fake world that encrypts g(K), a wrong Wilson centre, a mislabelled byte map, non-zero padding accepted, windows read a byte late, the mauling rule comparing with m, both §4.1d bites and an accessibility bite; and, from the review of 2026-12-31, E′ skipping its key branch for the zero key, E′ labelled or worded authenticated, a forger that never tries flag 01, rejections counted as forgeries, the signed difference reversed and a one-sided alarm) and 13 in `mutations/check-student-challenge.mjs` (inverted and half-key scorers, KDM of zeros, encrypt of zeros, a restarting nonce tape, kdm twice or with arguments, a fifth encryption, messages and answers of any length, sticky failure, a closed game, the random source). Evidence in `mutations/observed.json` and `docs/evidence/student-challenge-mutations.json`.
- **Accessibility gate: 4 full-drive tests** — axe-core WCAG 2.1 A/AA, arithmetic and non-text contrast, reflow at 380px, scroll-region and focus oracles over every driven state in dark and light.

## Claim-to-evidence table

The full table is in [claims.md](claims.md).

## Negative claim

> This scheme showed no advantage in the IND-CPA game you just ran. That says nothing about encrypting its own key — the same scheme hands the key over the moment it does.

Evidence fixture (exhibit 04, "Run both games on one scheme"): E′ plays 500 chosen-plaintext games against the key-guess adversary and 100 real-or-fake KDM games, then one key recovery. Every check the scheme makes passes — every reply 61 bytes, every reply decrypted back, every GCM tag verified, no advantage in the chosen-plaintext game, the KDM reply well-formed — and the verdict reads **NO ADVANTAGE IN IND-CPA — AND KEY LEAKED**.

## Notes on the brief

The brief is in [docs/brief.md](docs/brief.md); decisions, including how the non-malleability part was scoped, are in [docs/decisions.md](docs/decisions.md); KAT sources in [docs/kat-sources.md](docs/kat-sources.md); accuracy findings in [docs/accuracy-findings.md](docs/accuracy-findings.md); DOI checks in [docs/doi-verification.json](docs/doi-verification.json).

## Performance

Exhibit 03 runs in a Web Worker: about one to three thousand games a second, depending on the adversary and the machine, stopped by Stop or a 60-second budget (an unfinished run reports nothing). Exhibit 04's fixture and exhibit 05's table run on the main thread in a second or a few.

## Non-goals

Circular security and selective opening (named, deferred), KDM-secure constructions (BHHO named), lossy encryption, affine KDM functions (an extension point in `src/games/kdm.ts`), chosen-ciphertext games, and the full simulation-based definition of non-malleability.

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Security as a game.** Shafi Goldwasser and Silvio Micali, “Probabilistic encryption,” Journal of Computer and System Sciences 28(2), 1984, pp. 270–299. [doi:10.1016/0022-0000(84)90070-9](https://doi.org/10.1016/0022-0000(84)90070-9). What a game is: Where security as a game begins: an adversary must not be able to tell encryptions apart, and encryption must therefore be randomized. Section 5.1 already warns about encrypting messages the adversary cannot produce on its own.
- **Symmetric chosen-plaintext security.** Mihir Bellare, Anand Desai, E. Jokipii and Phillip Rogaway, “A concrete security treatment of symmetric encryption,” 38th Annual Symposium on Foundations of Computer Science (FOCS 1997), pp. 394–403. [doi:10.1109/SFCS.1997.646128](https://doi.org/10.1109/SFCS.1997.646128). What a game is: Chosen-plaintext security for symmetric encryption as a game with an oracle, in left-or-right and real-or-random forms, with advantage measured as a concrete number. The chosen-plaintext game: Why the real-or-zero form is a fair way to play the game: the paper relates real-or-random and left-or-right security with concrete bounds.
- **Key-dependent messages.** John Black, Phillip Rogaway and Thomas Shrimpton, “Encryption-Scheme Security in the Presence of Key-Dependent Messages,” Selected Areas in Cryptography (SAC 2002), 2003, pp. 62–75. [doi:10.1007/3-540-36492-7_6](https://doi.org/10.1007/3-540-36492-7_6). The envelope: Section 2 gives the separating example this envelope makes fixed-length: output 0 followed by an ordinary ciphertext when the message is not the key, and 1 followed by the key when it is. The chosen-plaintext game: Section 3 states the chosen-plaintext game this exhibit runs: a Real oracle encrypts each message asked for, a Fake oracle encrypts that many zero bits, and the advantage is the difference in how often the adversary says Real. The key-dependent game: Definition 4.1: the KDM game, where the adversary names a fixed-length function g and the challenger encrypts g of the keys or that many zero bits. Section 4 notes that IND-CPA does not imply it. What is not here: KDM security defined for a vector of keys, of which cycles are a special case, and a KDM-secure scheme in the random-oracle model — neither built here. Challenge: The game the Challenge plays: your program may ask for the encryption of the key itself, and recovers the key when the scheme lets it.
- **AES-GCM.** Morris J. Dworkin, “Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC,” NIST Special Publication 800-38D, 2007. [doi:10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D). The envelope: The standard for AES-GCM, the authenticated cipher inside the envelope’s 00 branch: a 96-bit nonce, the ciphertext and a 128-bit tag. Flip a bit: The GCM authentication tag the flipped ciphertext fails, and the counter mode underneath it that would have accepted the flip on its own.
- **Circular security from DDH.** Dan Boneh, Shai Halevi, Mike Hamburg and Rafail Ostrovsky, “Circular-Secure Encryption from Decision Diffie-Hellman,” CRYPTO 2008, LNCS 5157, pp. 108–125. [doi:10.1007/978-3-540-85174-5_7](https://doi.org/10.1007/978-3-540-85174-5_7). The key-dependent game: Why the game is not academic: the introduction gives a backup system that encrypts a disk holding its own backup key, and a disk-encryption key that can land on the disk it encrypts. What is not here: The first public-key scheme proven circular-secure without random oracles, from Decision Diffie–Hellman, secure for affine functions of the keys. Named, not built.
- **Non-malleability.** Danny Dolev, Cynthia Dwork and Moni Naor, “Nonmalleable Cryptography,” SIAM Journal on Computing 30(2), 2000, pp. 391–437. [doi:10.1137/S0097539795291562](https://doi.org/10.1137/S0097539795291562). Flip a bit: Defines non-malleability: from a ciphertext, an adversary should not be able to produce a ciphertext of a related message, beyond what it could do without seeing it.
- **Relations among notions.** Mihir Bellare, Anand Desai, David Pointcheval and Phillip Rogaway, “Relations among notions of security for public-key encryption schemes,” CRYPTO 1998, pp. 26–45. [doi:10.1007/BFb0055718](https://doi.org/10.1007/BFb0055718). Flip a bit: Relates the notions for public-key encryption: non-malleability under chosen-plaintext attack implies indistinguishability, but not the other way round. The same gap exists for symmetric schemes, and AES-CTR falls into it here.
- **Authenticated encryption.** Mihir Bellare and Chanathip Namprempre, “Authenticated Encryption: Relations among Notions and Analysis of the Generic Composition Paradigm,” ASIACRYPT 2000, pp. 531–545. [doi:10.1007/3-540-44448-3_41](https://doi.org/10.1007/3-540-44448-3_41). Flip a bit: Authenticated encryption: ciphertext integrity together with chosen-plaintext security gives chosen-ciphertext security, which is why AES-GCM’s tag refuses the flipped ciphertext.
- **Circular security, named.** Jan Camenisch and Anna Lysyanskaya, “An Efficient System for Non-transferable Anonymous Credentials with Optional Anonymity Revocation,” EUROCRYPT 2001, pp. 93–118. [doi:10.1007/3-540-44987-6_7](https://doi.org/10.1007/3-540-44987-6_7). What is not here: Circular security, defined for an anonymous credential system in which encrypting a key cycle discourages users from sharing their keys.
- **Selective opening.** Mihir Bellare, Dennis Hofheinz and Scott Yilek, “Possibility and Impossibility Results for Encryption and Commitment Secure under Selective Opening,” EUROCRYPT 2009, pp. 1–35. [doi:10.1007/978-3-642-01001-9_1](https://doi.org/10.1007/978-3-642-01001-9_1). What is not here: Selective-opening security: the adversary opens some ciphertexts, messages and coins, and must learn nothing more about the rest than a simulator would. Built from lossy encryption. Named, not built.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Hidden Bit](https://systemslibrarian.github.io/crypto-lab-hidden-bit/)
- [AES Modes](https://systemslibrarian.github.io/crypto-lab-aes-modes/)
- [Commit Gate](https://systemslibrarian.github.io/crypto-lab-commit-gate/)
- [Salamander](https://systemslibrarian.github.io/crypto-lab-salamander/)

<!-- END GENERATED RELATED DEMOS -->

## Challenge and Python kit

The final tab uses the shared Challenge component and self-hosted Pyodide. Your Python `recover(oracle)` may call `oracle.kdm()` once (the encryption of the key under itself) and `oracle.encrypt(m)` up to four times, and returns 32 bytes. You win when they are the key.

- **E′, the separating envelope:** read bytes 1–32 of `kdm()` — success 1.
- **AES-256-GCM:** no method is known that beats guessing a 256-bit key; the worked program scores 0. An observation, not a proof.
- **XOR with the key:** `kdm()` returns zeros, but `encrypt(0…0)` is the key — success 1, a chosen-plaintext failure rather than a KDM one.

Download `kdm-gate-python-kit.zip` from the panel for `oracle.py`, `run_game.py`, a pure-Python AES-256-GCM, the starter, worked solutions, shared fixtures and native tests. The contract and derivations are in [docs/attack-challenge.md](docs/attack-challenge.md).

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
