# Challenge: recover the key with one key-dependent query

The Challenge tab and the Python kit run the same game. Each game draws a fresh
32-byte key K. You may ask once for the encryption of K under itself — the one
question the chosen-plaintext game never lets an adversary ask — and up to
four times for the encryption of messages you choose. Return K.

## Game contract

- **One game.** The page draws 92 random bytes with one
  `crypto.getRandomValues` call, the kit with one `secrets.token_bytes` call.
  Bytes 0–31 are K. Bytes 32–91 are a tape: each AES-GCM encryption takes the
  next 12 bytes as its nonce. E′'s key branch and the XOR pad take none.
- **Exercises.**
  - `envelope` — E′: `00 ‖ nonce ‖ AES-256-GCM_K(nonce, m) ‖ tag` (61 bytes)
    when m ≠ K, and `01 ‖ K ‖ 00×28` when m = K.
  - `gcm` — AES-256-GCM: `nonce ‖ ciphertext ‖ tag` (60 bytes).
  - `xorpad` — `m ⊕ K` (32 bytes). A deliberately broken control.
- **Oracle.** `oracle.kdm()` takes no arguments, at most once: it returns
  E_K(K). `oracle.encrypt(m)` takes exactly 32 bytes, at most 4 times: it
  returns E_K(m). Both return bytes.
- **Answer.** Exactly 32 bytes. You win when they equal K.
- **Fail-closed.** A second `kdm()`, a fifth `encrypt()`, an argument of the
  wrong type or length, an answer that is not 32 bytes, an exception or a game
  longer than 4 seconds stops the whole batch; a misuse your program catches
  still ends the game.
- **Metric.** Success rate = games won ÷ games, with a Wilson 95% interval.
  Each game draws a new key and new nonces.

## Predictions, derived before implementation

From the definitions alone:

- **envelope, worked program:** `kdm()` asks for E′_K(K). Since the message
  equals the key, E′ returns `01 ‖ K ‖ 00×28`; bytes 1–32 are K. **Success 1.**
- **gcm, worked program:** E_K(K) is `nonce ‖ AES-GCM_K(nonce, K) ‖ tag`: the
  flag test fails (60 bytes), `encrypt(0…0)` returns 60 bytes, and the program
  returns 32 zero bytes, which equal K with probability 2^-256. **Success 0.**
  No method is known that recovers K from these replies; that is an
  observation about AES-GCM, not a proof of KDM security.
- **xorpad, worked program:** `kdm()` returns K ⊕ K = 0^32 (32 bytes, not 61),
  so the first test fails; `encrypt(0^32)` returns 0^32 ⊕ K = K. **Success 1** —
  a chosen-plaintext failure, not a KDM one.
- **control** (no KDM query; bytes 1–32 of the encryption of `A`×32): for E′ and
  GCM those bytes are nonce and ciphertext; for the XOR pad they are
  (A⊕K)[1..31] followed by a zero byte. **Success 0** everywhere.
- **starter** (one `kdm()`, answer 0^32): **success 0** everywhere.

The unit tests (`src/challenge/kdm-game.test.ts`), the shared fixtures, the
Python kit's tests and the browser tests assert exactly these numbers.

## For instructors

1. Have students predict, for each scheme, whether one KDM query or ordinary
   encryptions can reveal K — before running anything.
2. Run the starter, the worked program and the control. Compare with the
   predictions.
3. Ask why E′ passes the chosen-plaintext game (exhibit 03) yet fails here, and
   why the XOR pad fails here although its KDM reply says nothing.
4. Ask what "0% against AES-GCM" does and does not show.

## Further reading

- **Security as a game.** Goldwasser and Micali, “Probabilistic encryption,” Journal of Computer and System Sciences, 1984. [doi:10.1016/0022-0000(84)90070-9](https://doi.org/10.1016/0022-0000(84)90070-9)
- **Symmetric chosen-plaintext security.** Bellare, Desai, Jokipii and Rogaway, “A concrete security treatment of symmetric encryption,” FOCS 1997. [doi:10.1109/SFCS.1997.646128](https://doi.org/10.1109/SFCS.1997.646128)
- **AES-GCM.** Dworkin, “Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC,” NIST SP 800-38D, 2007. [doi:10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D)
- **Circular security from DDH.** Boneh, Halevi, Hamburg and Ostrovsky, “Circular-Secure Encryption from Decision Diffie-Hellman,” CRYPTO 2008. [doi:10.1007/978-3-540-85174-5_7](https://doi.org/10.1007/978-3-540-85174-5_7)
- **Non-malleability.** Dolev, Dwork and Naor, “Nonmalleable Cryptography,” SIAM Journal on Computing, 2000. [doi:10.1137/S0097539795291562](https://doi.org/10.1137/S0097539795291562)
- **Relations among notions.** Bellare, Desai, Pointcheval and Rogaway, “Relations among notions of security for public-key encryption schemes,” CRYPTO 1998. [doi:10.1007/BFb0055718](https://doi.org/10.1007/BFb0055718)
- **Authenticated encryption.** Bellare and Namprempre, “Authenticated Encryption: Relations among Notions and Analysis of the Generic Composition Paradigm,” ASIACRYPT 2000. [doi:10.1007/3-540-44448-3_41](https://doi.org/10.1007/3-540-44448-3_41)
- **Circular security, named.** Camenisch and Lysyanskaya, “An Efficient System for Non-transferable Anonymous Credentials with Optional Anonymity Revocation,” EUROCRYPT 2001. [doi:10.1007/3-540-44987-6_7](https://doi.org/10.1007/3-540-44987-6_7)
- **Selective opening.** Bellare, Hofheinz and Yilek, “Possibility and Impossibility Results for Encryption and Commitment Secure under Selective Opening,” EUROCRYPT 2009. [doi:10.1007/978-3-642-01001-9_1](https://doi.org/10.1007/978-3-642-01001-9_1)
- **Key-dependent messages — the game this Challenge plays.** Black, Rogaway and Shrimpton, “Encryption-Scheme Security in the Presence of Key-Dependent Messages,” SAC 2002. [doi:10.1007/3-540-36492-7_6](https://doi.org/10.1007/3-540-36492-7_6)
