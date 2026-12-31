# Claims and their evidence — KDM Gate

Every claim the page makes, how it is produced, the test that pins it, the source, and how far it can be read.

| Claim | Execution mode | Evidence (test name) | Source | Interpretation limit |
|---|---|---|---|---|
| AES-256-GCM and AES-256-CTR through WebCrypto match NIST vectors longer than one block | computed (WebCrypto) | unit `GCM test case 15…`, `GCM test case 16…`, `SP 800-38A F.5.5 CTR-AES256.Encrypt, four blocks` | McGrew–Viega GCM test cases (SP 800-38D); SP 800-38A F.5.5 | The browser's AES, not a hand-rolled one |
| E′ is 61 bytes for every message; m ≠ K gives `00 ‖ nonce ‖ GCM ‖ tag` equal to node:crypto's GCM and decrypts to m; m = K gives `01 ‖ K ‖ 0^28` and decrypts to K | computed | unit `1,000 seeded messages m ≠ k…`, `E′_k(k) = 0x01 ‖ k ‖ 0^28…`; claims `the envelope: every ciphertext re-decrypted with node:crypto…` | BRS 2002 §2 (made fixed-length by the brief) | Artificial on purpose |
| D′ rejects wrong length, unknown flag, non-zero padding and a failed tag, naming each | computed | unit `FAIL-CLOSED: the envelope rejects…` (4 tests); claims `the envelope…` | — | Strict padding is this lab's parsing choice |
| The IND-CPA game (real-or-zero) has no M ≠ K guard | computed | unit `the game has no M ≠ K guard…` | BRS 2002 §3 | — |
| E′ in the chosen-plaintext game: no advantage observed for the written adversaries; the key-guess adversary wins exactly the Fake games | statistical demonstration (N and Wilson 95% interval shown, not gated); deterministic parts gated | unit `key guess against E′…`; claims `the chosen-plaintext game: every count re-derived from the run…` | BRS 2002 §3; FACTS 2 argument | "No advantage observed in N games", never "secure"; the argument rests on AES-GCM |
| The verdict rule: ADVANTAGE FOUND only below a one-in-a-million fair-coin tail | computed | unit `fair-coin tail by hand…`, `the alarm rule…` | — | Below 21 games a perfect distinguisher is not called |
| The XOR pad loses the chosen-plaintext game to the repeat test in every game | computed | unit `repeat test…`; claims `the chosen-plaintext game…` | — | A deliberately broken control |
| One KDM query (g = identity) to E′ returns K in bytes 1–32; the adversary's answer equals K and opens the next intercepted message | computed | unit `E′: one identity query hands the adversary the key…`; claims `the key-dependent game: the key read from the reply equals the real key…` | BRS 2002 §4, Definition 4.1 | One key; identity function |
| The same adversary does not recover the key from AES-GCM, AES-CTR or the XOR pad | computed | unit `AES-GCM, AES-CTR and the XOR pad: the same adversary does not recover the key` | — | This adversary failed; no KDM proof for those schemes |
| Affine and other functions of the key are refused in both worlds | computed | unit `FAIL-CLOSED: affine and other functions…`; claims `the key-dependent game…` | BHHO 2008 (affine class named) | Extension point, not built |
| AES-CTR delivers m ⊕ Δ from a mauled ciphertext; AES-GCM and E′ refuse it; the XOR pad delivers it | computed | unit `the mauling experiment…` (3 tests); claims `flip a bit: AES-CTR delivers m ⊕ Δ and node:crypto agrees…` | DDN 2000; BDPR 1998; Bellare–Namprempre 2000 | One fixed relation, not the full NM definition |
| The four-scheme, three-game table | computed per cell | claims `flip a bit…` (every cell re-derived) | as above | Each cell measures one adversary |
| Challenge: the worked program wins 1, 0, 1; control and starter never; the kit rebuilds every page reply with its own AES-GCM | computed | unit `the worked program wins exactly as predicted…`, fixtures; Python `test_shared_browser_python_fixtures`, `test_worked_program_wins_exactly_as_predicted`; claims `the worked Python program wins exactly as predicted…` | BRS 2002 | 0% against AES-GCM is an observation, not a proof |
| Negative claim | computed | claims `the negative claim: no advantage in IND-CPA and the key leaked, with every check green` | BRS 2002 | See below |

## Negative claim

> This scheme showed no advantage in the IND-CPA game you just ran. That says nothing about encrypting its own key — the same scheme hands the key over the moment it does.

Fixture: exhibit 04, "Run both games on one scheme". Every check the page performs is enforced and green (lengths, round trips, GCM tags, no advantage in 500 chosen-plaintext games, a well-formed KDM reply), the IND-CPA panel reads NO ADVANTAGE OBSERVED IN THIS GAME with N shown, and the verdict is NO ADVANTAGE IN IND-CPA — AND KEY LEAKED. Bite tests: `scripts/mutate.mjs` removes the negative-claim text (assertion 3 fails) and switches a check off (assertion 2 fails).
