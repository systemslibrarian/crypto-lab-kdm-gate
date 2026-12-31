# Build brief — crypto-lab-kdm-gate

Written 23 November 2026; revised the same day after an external review (corrections are built into the text). Paste this whole file to the coding agent, or save it as `brief.md` in the new
repo. It is self-contained apart from `_MASTER-TEMPLATE.md`, which must be in the repo root (or
readable at `audits/_MASTER-TEMPLATE.md` in the crypto-lab catalog repo).

> **STATUS: READY — build after the PRE-FLIGHT checks and the items marked "confirm".**
> - Renamed from "Notion Ladder" in the review.

**Where this lab came from.** The owner's Master Catalog (Google Sheet "00 - Master Catalog - All
Crypto Papers") was matched against all 264 Crypto Lab labs on 23 November 2026. 122 papers in the
owner's library matched no existing lab well and were grouped automatically under
"Proposed: Notion Ladder" (see the catalog's **Proposed New Labs** tab and the packet file
"CL packets - Proposed new labs"). That grouping is loose. Build from the canonical sources below,
not from the whole group.

**Using the owner's papers.** The sources below are in the Master Catalog with Paper IDs, DOIs and
Google Drive links; your session has Drive access — read them there to fill gaps and to confirm
every fact this brief tells you to confirm. Some copies are paywalled or institution-licensed:
use what you learn from them, cite them by title and DOI, quote at most a sentence where exact
wording matters, and never copy text, figures, tables or the PDFs themselves into the repo or the
README. Figures and tables from the papers may be recreated from the underlying concepts and the
lab's own computed data, in the lab's own design. Do not trace or replicate a paper's figure
layout, labels, or styling. Sources marked "not in the library" must be obtained from the
publisher; if you cannot reach one, say so in your report and do not reconstruct its content from
memory.

---

## KICKOFF (read this first)

Build a new Crypto Lab browser demo (Vite + TypeScript, static site, no backend) in the
repository **`crypto-lab-kdm-gate`**.

Read `_MASTER-TEMPLATE.md` in full and treat it as the BINDING spec for build, teaching, look,
accessibility, README and deploy. If `audits/kickoff.md` has been given to you, it governs how you
work inside this repo. This brief supplies only the demo-specific facts and the acceptance checks.
Where the template and this brief disagree on build/teach/look/a11y, the template wins. Where this
brief states cryptographic facts, check them against the cited primary source and by computation;
if you find one wrong, do not silently deviate: write "Brief said X; that is wrong because Y
(source or computation)" in your report and build the correct thing.

Build to every standard in the template, in its order: §1 Build, §3 Look, §2 Teach,
§4 Accessibility (including §4.1a setup rules, §4.1b claims suite, §4.1c mutation discipline run
from a script, §4.1d negative claim, §4.1e zero-test guard), §5 README, §6 Deploy with §6.1 and §6.2.

Hard rules (from the template; repeated because they are the ones that get broken): real
computation only, never a canned or simulated verdict; honest scoping in the page and the README;
do NOT weaken a gate to get a green run; if something cannot pass honestly, leave it failing and
say so. Do not touch the shared catalog files. Copy the top bar from an existing lab. Copy the
accessibility gate and `claims.spec.ts` shape from `crypto-lab-schnorr-forge` and rewrite every
lab-specific passage. Tests are written from the expected outcomes in this brief and the cited
sources, never from your own implementation's output; a mutation must break the mechanism behind a
verdict, not the flag that displays it.

When done, report: one-line summary with the test count; the mutation ledger (each mutation,
killed or not); every "confirm" item below with what the source actually says; confirmation that
grouping / auto-merge / PR gate / workflow_dispatch are all present; and the card metadata listed
at the end of this brief.

---

## BATCH-WIDE REQUIREMENTS (apply to every lab in this batch)

1. **Claim-to-evidence table** in the README and in a `claims.md`: claim | execution mode (computed / simulated model / text only) | evidence (test name) | source (section/page) | interpretation limit.
2. **Split the tests:** deterministic correctness; source KATs; property tests; statistical demonstrations. Only the first three gate CI. Statistical results are displayed with N and a 95% confidence interval and never used as flaky pass/fail cut-offs.
3. **Randomness:** the UI uses `crypto.getRandomValues`; tests inject a deterministic seeded RNG through an interface. Test seeding must never leak into the shipped default (a test asserts the default RNG is the cryptographic one).
4. **Exact encodings:** state the byte encoding of every hash/HMAC input, transcript, group element, integer and domain-separation label, in the code comments and the README.
5. **Independent oracle:** every "brief author's computation" is reproduced by a concrete independent route — a published vector, a second algorithm, an algebraic invariant, or a separately written reference in the test — and is never the only oracle.
6. **Boundaries:** subgroup/on-curve checks, canonical encodings, strict parsing and domain-separated transcript hashes wherever group elements, signatures or ciphertexts cross a module boundary.
7. **Threat-model line on every attack exhibit:** attacker inputs, oracle access, trusted components, success event, and what the exhibit does not establish.
8. **Units:** report trials, queries, samples and operations as separate, named quantities.
9. **No stochastic ordering assertions** ("A must be lower than B") unless a theorem guarantees them; use fixed fixtures or estimates with uncertainty.
10. **Wording:** never "secure" from a browser trial. Use "passed this check", "observed in this experiment", or "no distinguisher found within this budget". A timeout is "not completed within the budget".
11. **Figures:** may be recreated from the papers' concepts and the lab's own computed data, in the lab's own design; never trace a paper's layout, labels or styling.

---

## NEW DEMO BRIEF

- Repo name:         crypto-lab-kdm-gate
- Short name (H1):   KDM Gate
- Subtitle:          Key-dependent messages · a scheme that passes IND-CPA and leaks its key
- One-liner:         Browser-based key-dependent-message security — an encryption scheme that passes the standard chosen-plaintext game side by side with the key-dependent-message game it fails, with a fixed-length envelope over real AES-GCM, both games run live, and the separation argument shown beside the measured results
- Concept to teach:  "Secure" always means secure in a game. Encrypting your own key is a situation the standard game never plays — and a scheme can pass the standard game and hand over its key the moment it encrypts it.
- Primitives/spec:   J. Black, P. Rogaway, T. Shrimpton, "Encryption-Scheme Security in the Presence of Key-Dependent Messages", SAC 2002 (library EP2002-0100). D. Boneh, S. Halevi, M. Hamburg, R. Ostrovsky, "Circular-Secure Encryption from Decision Diffie-Hellman", CRYPTO 2008 (CL13849). M. Bellare, D. Hofheinz, S. Yilek, "Possibility and Impossibility Results for Encryption and Commitment Secure under Selective Opening", EUROCRYPT 2009 (EP2009-0101).
- Accent (--accent): #88d147   (assigned centrally for this batch of 25 to differ from every accent recorded in the crypto-lab corpus on 23 November 2026; confirm against the live catalog and neighbouring cards)
- Favicon emoji:     🪜
- In scope:          see SCOPE below
- Non-goals:         see SCOPE below

GitHub "About" line: use the one-liner above.

---

## PRE-FLIGHT (verify, do not assume)

1. Confirm the repository name is free under `systemslibrarian` and no catalog card is titled
   "KDM Gate".
2. In the catalog repo, search `CATALOG.md`, `corpus/labs.jsonl` and the lab READMEs for
   `key-dependent`, `circular security`, `KDM`, `selective opening`. If an existing lab already teaches this lab's core
   mechanism, STOP and report which lab and which panel — do not build a duplicate.
3. Labs the brief author expects to be neighbours (link the ones that exist under Related Demos,
   and do not re-teach what they already teach):
   - Hidden Bit (`crypto-lab-hidden-bit`)
   - Commit Gate (`crypto-lab-commit-gate`)
   - Salamander (`crypto-lab-salamander`)
   - AES Modes (`crypto-lab-aes-modes`)
4. Playwright port: ask the catalog tool (`node tools/port-sync.js` in the catalog repo). If you
   cannot reach the catalog repo, stop and ask the owner for a port. Never 4173.

---

## SOURCES AND WHAT EACH IS FOR

In the owner's Master Catalog (rows marked "intake (new)" were supplied on 23 November 2026 and sit in the Drive folder "04 - Upload New Papers Here" until catalogued):

| Paper ID | Title | Year | Venue | DOI | Copy |
|---|---|---|---|---|---|
| EP2002-0100 | Encryption-Scheme Security in the Presence of Key-Dependent Messages | 2002 | Selected Areas in Cryptography | 10.1007/3-540-36492-7_6 | [Drive](https://drive.google.com/file/d/134_Posxh6VCb1ndsPTvZmw7ojBR-9Ltt/view?usp=drivesdk) |
| CL13849 | Circular-Secure Encryption from Decision Diffie-Hellman | 2008 | Advances in Cryptology – CRYPTO 2008 | 10.1007/978-3-540-85174-5_7 | [Drive](https://drive.google.com/file/d/1zPd4T6q8tV68yRjJbFYb9ud1FjClnrQs/view) |
| EP2009-0101 | Encryption Schemes Secure under Selective Opening Attack | 2009 | — | — | [Drive](https://drive.google.com/file/d/1GoIZs-Itwp0kmYxNy2tx6ADHVlw5onjb/view?usp=drivesdk) |
| EP2008-0168 | Possibility and impossibility results for selective decommitments | 2008 | Journal of Cryptology | 10.1007/s00145-010-9066-x | [Drive](https://drive.google.com/file/d/1Xj8NtmWChhvs7VyaFeR2Hz8-EnrO2VqH/view?usp=drivesdk) |

Not in the library (obtain from the publisher; cite by title, authors, venue, year):
- none named

---

## FACTS (write tests from these, not from your code)

1. **Separating scheme, fixed length.** Keys and messages are 32 bytes. E'_k(m) is a 61-byte string: if m ≠ k, 0x00 ‖ nonce (12) ‖ AES-256-GCM_k(nonce, m) (32 + 16); if m = k, 0x01 ‖ k ‖ 28 zero bytes. Decryption: flag 0x01 → return bytes 1–32; flag 0x00 → GCM-decrypt; any other flag or length → reject. E' decrypts correctly for every m.
2. **Why E' is IND-CPA (argument, not measurement).** An adversary that never submits m = k sees only AES-GCM ciphertexts; submitting k requires guessing a 256-bit key. *(Qualified after the outside review of 2026-12-31: the bound is AES-GCM's own advantage — which assumes non-repeating random 96-bit nonces, at most q(q − 1)/2⁹⁷ — plus the chance an adaptive adversary submits k, bounded by key recovery from AES-GCM rather than one blind guess, plus 2⁻²⁵⁶ for the all-zero key in the Fake world. BRS print the construction without a proof.)* The page shows this argument in text; the game result is displayed as "no advantage observed in N games", never "secure".
3. **KDM:** a KDM query for f(k) = k makes E' output k in clear.
4. **Deferred, named only:** circular security (two-key cycles need their own multi-key construction from the source; the one-key separation does not give it automatically) and selective opening (needs BHY's simulation-based definition; "guess the unopened messages" is not by itself a failure). Each is a possible future lab.

---

## SCOPE

In scope, as exhibits in this order:

1. **What a game is.** Link Hidden Bit; plain intro.
2. **The envelope.** E' with every byte labelled; decryption shown for both flags.
3. **IND-CPA game.** Run live; "no advantage observed" with N and interval, beside the text argument.
4. **KDM game.** Ask for Enc(k): key read from the ciphertext.
5. **What is not here.** Circular security and selective opening, named with sources and why they need their own constructions.

Non-goals (say so on the page and in the README): circular security and selective opening (named, deferred), KDM-secure constructions (BHHO named), lossy encryption.

---

## SECURITY / CORRECTNESS INVARIANTS

1. Underlying encryption is real AES-GCM; separations are clearly labelled artificial.
2. Games run against the real code with trial counts shown.

If an invariant conflicts with a feature, the invariant wins.

---

## ARCHITECTURE

`schemes/aesgcm.ts`, `schemes/separating.ts`, `games/indcpa.ts`, `games/kdm.ts`. Pure modules with no DOM under `src/`, UI under `src/ui/`, long runs in a cancellable
worker with a time budget ("not finished within the budget" is never reported as a result).

---

## UI AND VISUAL SEMANTICS

Follow §3. Game panels with challenger/adversary columns; advantage counters. State is never carried by colour alone (icon + text + colour); layout stacks
below 640px; plain-language "what is this / why it matters" intro before any number or hex.

---

## EDGE CASES (each fails closed and teaches via its message)

- Ciphertext of wrong length or unknown flag: rejected.
- KDM query for a function other than identity: listed as unsupported.
- N games < 100: displayed with interval and a warning.

---

## EXTENSION SEAMS (shape now, do not build)

Affine KDM functions. Mark each with `// [extension] point` and name it on the page as "not built here".

---

## ACCEPTANCE CHECKS — expected outcomes, derived independently of any implementation

Values marked "brief author's computation" were computed in Python from the definitions stated
here; reproduce them with your own code. Any value labelled "confirm" must be checked against the
named source before it becomes a test.

**A. Envelope:** for 1,000 seeded m ≠ k, decrypt(E'_k(m)) = m and the length is 61; E'_k(k) = 0x01 ‖ k ‖ 0^28 and decrypts to k; malformed lengths/flags rejected.
**B. KDM:** the adversary outputs k exactly from one KDM query; compared with the real key.
**C. IND-CPA game:** a guard test proves the game rejects adversary messages equal to k only if the game definition says so — otherwise the guard is absent and the argument in FACTS 2 is shown. The measured result is displayed (N, interval), not gated.
**D. Mutations:** (1) flag omitted (ciphertext lengths then differ: killed by the length test); (2) m = k branch encrypts instead of leaking (KDM test fails); (3) KDM game compares to a different key; (4) decrypt ignores the flag.
**E. Fail-closed named tests:** each EDGE CASE.
**F. Added after the outside review of 2026-12-31 (docs/review-2026-12-31.md), worked by hand:** (K1) with the key 0^32 the Fake world encrypts 0^32 = K, so E′ replies 01 ‖ 0^60 and an adversary that says Fake on flag 01 wins every game; with every GCM nonce forced equal, the repeat test is right in 200 of 200 games against E′ and AES-GCM. (K2) a flag-01 envelope 01 ‖ P ‖ 0^28 written without the key decrypts to P under any key; per 50 key-less forgeries E′, AES-CTR and the XOR pad accept 50 and AES-GCM 0; the page never words E′ as authenticated. (K3) Pr[Real | Real] − Pr[Real | Fake] is +1 for an always-right adversary, 0 for one that always says Real, −1 for an always-wrong one (also flagged: the alarm is two-sided); with 3 Real of 10 games and counts 2 and 1 it is 2/3 − 1/7 while 2·rate − 1 = 0.6.

---

## NEGATIVE CLAIM (§4.1d)

Claim, scoped to the construction on the page: **"This scheme showed no advantage in the IND-CPA game you just ran. That says nothing about encrypting its own key — the same scheme hands the key over the moment it does."**

Evidence fixture: Exhibit 4: IND-CPA panel reads `NO ADVANTAGE OBSERVED IN THIS GAME` (N shown) beside the KDM result, verdict `NO ADVANTAGE IN IND-CPA — AND KEY LEAKED`.

The three §4.1d assertions go in `e2e/claims.spec.ts`. Bite tests: delete the negative-claim text
and assertion 3 must fail; break a check inside the fixture and assertion 2 must fail.

---

## README NOTES

Follow §5. "What It Is" names the exact primitives, the security model, what is real vs modelled,
and "not production software — a teaching demo". "When to Use It" includes at least one "do NOT".
"What Can Go Wrong" is the concept line. "Real-World Usage": only what a cited primary source
states, with dates. "Build & Verify": test count, the KATs above, the mutation ledger summary, and
the a11y gate. Credit papers by title, authors and DOI, linking publisher pages, never PDF copies.
Label the separation as artificial and explain why that is how separations work; name the deferred notions. Renamed from "Notion Ladder" because the scope is one notion.

---

## CARD METADATA TO REPORT BACK (for the catalog session; do not edit the catalog yourself)

Title: KDM Gate. Subtitle as above. Suggested category: the category of foundations/security-games labs (check CATEGORIES). Suggested level:
advanced. Chips: only what the source actually implements. Accent #88d147. After the
lab is live, the catalog session should rerun the Master Catalog lab match so the "Proposed:
Notion Ladder" papers move to this lab.

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
