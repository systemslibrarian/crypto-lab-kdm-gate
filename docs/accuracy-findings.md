# Accuracy findings

Checked 2026-12-31 against the sources read (Drive copies of the owner's
library for EP2002-0100, CL13849 and EP2009-0101; NIST PDFs for the vectors).

| # | Claim | Source and section | Finding | Disposition |
|---|---|---|---|---|
| 1 | The separating example: 0 ‖ E_K(M) if M ≠ K, 1 ‖ K otherwise | Black, Rogaway, Shrimpton, SAC 2002, §2 | Matches. BRS's example is not fixed-length (`1 ‖ K` is shorter than `0 ‖ E_K(M)`); the brief's padding to 61 bytes is a refinement so length cannot distinguish the branches. | Built as the brief specifies; the page credits §2 and calls the fixed length the brief's. |
| 2 | IND-CPA does not imply KDM security | BRS §4 ("easily seen not to be implied by IND-CPA") | Matches. | No change. |
| 3 | IND-CPA game as Real (E_K(M)) vs Fake (E_K(0^|M|)) | BRS §3 | Matches; the exhibit plays this form. | No change. |
| 4 | KDM game: functions g of the key vector, fixed-length, Real E_{K_j}(g(K)) vs Fake E_{K_j}(0^|g(K)|) | BRS §4, Definition 4.1 | Matches; built for one key. | Multi-key (cycles) named as not built. |
| 5 | BRS give a KDM-secure scheme in the random-oracle model | BRS §1 Contributions and §5 | Matches. | No change. |
| 6 | Backup and disk-encryption examples of a key encrypted under itself | Boneh, Halevi, Hamburg, Ostrovsky, CRYPTO 2008, §1 (p. 109) | Matches: a backup system storing its key on the disk it encrypts; BitLocker's key ending up on the disk. The page paraphrases without naming the product. | No change. |
| 7 | BHHO: circular-secure public-key encryption from DDH without random oracles, KDM-secure for affine functions of the keys | BHHO abstract, §1 and Definition 2 (affine functions over the group) | Matches. | No change. |
| 8 | Circular security named by Camenisch and Lysyanskaya for anonymous credentials, to discourage key sharing | BHHO §1 (p. 109), citing CL01 | Matches as cited by BHHO; CL01 itself not read beyond its title and pages. | Recorded. |
| 9 | Goldwasser and Micali §5.1 already warned about encrypting messages the adversary cannot produce | BHHO §1 citing GM84 §5.1 | Taken from BHHO's citation; GM84 not read directly. | Recorded; wording kept close to BHHO's. |
| 10 | Selective opening: the adversary opens some ciphertexts with their coins; the rest must stay private relative to a simulator; schemes from lossy encryption; IND and SS definitions | Bellare–Yilek full version (EP2009-0101), abstract and §1.1 | Matches. Also: "Results subsequent to ours show that IND-CPA does not imply SS-SOA-C" (footnote 2). | No change; the page does not claim the implication either way. |
| 11 | The brief lists EP2009-0101 under BHY EUROCRYPT 2009 | Drive copy title page | EP2009-0101 is Bellare and Yilek, "Encryption Schemes Secure under Selective Opening Attack", the updated full version of the encryption part of the BHY EUROCRYPT paper. | Cited BHY by its own DOI; recorded in doi-verification.json. |
| 12 | Non-malleability implies indistinguishability, not conversely (public key) | Bellare, Desai, Pointcheval, Rogaway, CRYPTO 1998 | From the paper's known results; the page scopes it to public-key encryption and says the symmetric gap is analogous. | Recorded (paper not re-read in this pass). |
| 13 | INT-CTXT + IND-CPA ⇒ IND-CCA | Bellare and Namprempre, ASIACRYPT 2000 | From the paper's known results. | Recorded (paper not re-read in this pass). |
| 14 | GCM: 96-bit nonce, 128-bit tag; KAT values | SP 800-38D; McGrew–Viega spec test cases 15 and 16 | Vectors pass in WebCrypto and in the kit's own AES-GCM. | No change. |
