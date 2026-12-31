# Decisions

Choices made while building KDM Gate, with the reason for each. The brief
(docs/brief.md) is binding on what to build; these record how.

## The games

- **IND-CPA is played in Black–Rogaway–Shrimpton's real-or-zero form** (SAC
  2002, §3): Real encrypts each message asked; Fake encrypts that many zero
  bytes. The brief says "the standard chosen-plaintext game" without fixing a
  form; using the source's own form keeps exhibit 03 and the KDM game of
  exhibit 04 (their Definition 4.1, also real-or-fake) one family. The hidden
  world is a fair coin, so advantage = 2·Pr[right] − 1 in expectation. The page
  labels that a signed estimate and also shows Pr[Real | Real] − Pr[Real | Fake]
  from the run's own counts (BRS's definition is that signed difference; many
  texts take its absolute value). Review of 2026-12-31, K3.
- **No M ≠ K guard** (acceptance check C). The BRS definition puts no
  restriction on the messages an adversary may ask. The game therefore has no
  guard, a unit test proves it (an adversary handed K submits it and wins every
  game), and the page shows the FACTS 2 argument instead.
- **The verdict rule is not the 95% interval.** "ADVANTAGE FOUND" requires
  the two-sided exact binomial tail for a fair coin to fall below 10⁻⁶; a 95%
  interval would raise a false alarm in one run in twenty, which batch
  requirement 9 and §4.1d's fixture cannot live with. The interval and the
  tail are both displayed. Consequence: at N ≤ 20 even a perfect distinguisher
  is not called (2·2⁻²⁰ > 10⁻⁶); the warning below 100 games covers it.
- **Three written adversaries** in exhibit 03: a coin flip; a repeat test
  (asks for M and for 0…0, says Real when the replies differ — it catches any
  deterministic scheme, which is why the XOR pad is offered as a control); a
  key guess (a random 32-byte guess; says Real when the reply carries flag 01).
- **KDM adversary.** It tests every 32-byte window w of the reply to
  g = identity, using only the public decryption algorithm, and accepts w when
  D_w(reply) succeeds and equals w. This is generic (it runs unchanged against
  every scheme in exhibit 05's table) and needs no second query.
- **KDM function classes.** Identity and constants are built; affine
  (K ⊕ Δ) and "any other function" are listed in the select and refused in both
  worlds with a named UNSUPPORTED message (edge case in the brief); the affine
  case carries the `// [extension] point` marker in `src/games/kdm.ts`.
- **Long runs.** Exhibit 03 runs in a Web Worker with Stop and a 60-second
  budget; an unfinished run shows "NOT FINISHED WITHIN THE BUDGET" and no
  numbers (brief: architecture). Exhibit 04's fixture (500 + 100 games) and
  exhibit 05's table run on the main thread: they take a second or a few.

## The envelope

- **Strict parsing of flag 01.** The brief says flag 01 returns bytes 1–32.
  This lab also requires the 28 padding bytes to be zero (batch requirement 6,
  canonical encodings) and rejects otherwise with reason `padding`. E′_K(K)
  always writes zeros there, so no honest ciphertext is affected.
- **Flag-01 envelopes need no key.** Anyone can write `01 ‖ x ‖ 0^28` and D′
  returns x. The page says so (exhibit 02's caveat, exhibit 05's threat model):
  E′ has no ciphertext integrity on that branch. It is not a mauling attack —
  the forger chooses x itself and learns nothing — so it does not change any
  measured result.

## The non-malleability part (roadmap addition)

The roadmap asked for "an exhibit or panel that shows malleability against a
non-malleable scheme with real computation", from the Non-Malleable Encryption
paper cluster. Scoped as follows:

- **One exhibit, 05 "Flip a bit"**, placed after the KDM game and before "What
  is not here", because it continues the lab's single lesson — a security
  notion is a game, and passing one game says nothing about the next — rather
  than opening a second topic.
- **The malleable scheme is AES-256-CTR with no tag; the non-malleable one is
  AES-256-GCM**, both through WebCrypto. The reader changes a 32-byte payment
  order ("PAY ALICE … $00100.00" → "PAY MALLO … $90100.00") in a ciphertext
  they cannot read, by XORing Δ = old ⊕ new into the ciphertext body. CTR
  delivers exactly the new order; GCM's tag refuses it; E′ (GCM inside)
  refuses it too; the XOR pad delivers it.
- **The experiment is one fixed relation**, m′ = m ⊕ Δ with Δ ≠ 0 and c′ ≠ c*,
  against a uniform m the adversary never sees, so a simulator without c* wins
  with probability 2⁻²⁵⁶. It is not the full simulation-based definition of
  Dolev–Dwork–Naor or Bellare–Desai–Pointcheval–Rogaway, and the page says so:
  0% means this attack failed, not that the scheme is non-malleable. GCM's
  guarantee is attributed to its tag through Bellare–Namprempre (INT-CTXT plus
  IND-CPA gives IND-CCA).
- **The table** plays four schemes × four experiments (IND-CPA with the
  repeat test, the mauling experiment, KDM key recovery, and — added after the
  review of 2026-12-31, K2 — a forger writing ciphertexts without the key), each cell a fresh
  real run, so the separations read in both directions: CTR passes IND-CPA and
  is mauled; E′ resists the flip and leaks its key; GCM fails none of these
  four adversaries; the XOR pad fails IND-CPA and mauling. A last column states
  each scheme's ciphertext integrity: E′ is not authenticated as a whole.
- **Not built:** chosen-ciphertext games, other relations, replay or
  reordering, and NM-secure public-key constructions.

## The Challenge

- **Kind: Recover; level: Advanced; tier A** (key recovery). Three exercises:
  the envelope (success 1), AES-GCM (0 for every known method — an
  observation, not a proof), the XOR pad (1, through a chosen-plaintext query,
  showing the two failures are different).
- **Randomness**: one 92-byte draw per game (key, then a 60-byte nonce tape),
  identical in the page and the kit, so fixtures replay byte for byte.
- **The Python kit has its own AES-256 and AES-256-GCM** in plain Python
  (`python/labkit/aes.py`), because the standard library has none and the
  student's answer depends on ciphertext bytes. It is checked against NIST
  vectors and against every reply the page recorded.

## Other

- **Accent** `#88d147` from the brief; checked absent from the catalog's
  `CATALOG.md` and `corpus/labs.jsonl` on 2026-12-31. The light audit palette
  uses `#467a1f` (white on it 5.17:1, 3.60:1 against the bar `#0b1512`).
- **Port 4772**, assigned by the session that commissioned this build; pinning
  it in `tools/playwright-ports.json` is the catalog session's step.
- **Pre-flight**: no catalog card teaches KDM, circular security or selective
  opening as a mechanism; "circular security" appears once in CATALOG.md, as a
  stated assumption of Shelf Oracle's BFV key-switching material, which this
  lab does not re-teach.
