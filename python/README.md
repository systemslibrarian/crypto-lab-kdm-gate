# KDM Gate — Python kit

Recover an encryption key with one key-dependent query, in plain Python.

```bash
python run_game.py starters/recover.py --exercise envelope
python run_game.py solutions/worked.py --exercise xorpad --trials 64
python -m unittest discover -s tests -v
```

Your program defines `def recover(oracle) -> bytes:`. It may call `oracle.kdm()`
once — the encryption of the key K under itself — and `oracle.encrypt(m)` up to
four times with a 32-byte message `m`. It returns 32 bytes. You win when they
are K.

As on the page, your program runs in a separate Python process. It receives an
oracle with the methods `kdm` and `encrypt` and nothing else. A second `kdm()`,
a fifth `encrypt()`, a bad argument, a malformed answer, an exception or more
than 4 seconds ends the whole run.

## Exercises

- `envelope`: E′ — `00 ‖ nonce ‖ AES-256-GCM ‖ tag` (61 bytes), or
  `01 ‖ K ‖ 0^28` when the message is the key.
- `gcm`: AES-256-GCM — `nonce ‖ ciphertext ‖ tag` (60 bytes).
- `xorpad`: `m ⊕ K` (32 bytes), a deliberately broken control.

## Files

- `labkit/aes.py` — AES-256 and AES-256-GCM in plain Python, written for this
  kit from FIPS 197 and SP 800-38D (the standard library has no AES). Checked
  against NIST vectors and against the page's own ciphertexts. Slow and not
  constant-time: a teaching mirror only.
- `labkit/game.py` — the game, written separately from the page from the same
  rules. Each game draws 92 bytes: K, then a tape of nonces.
- `fixtures/cases.json` — six games the page played from fixed bytes, with
  every reply each program received; the tests rebuild every reply here, byte
  for byte, and replay the programs.
- `starters/recover.py` — one KDM query, then a guess of all zeros.
- `solutions/worked.py` — read the key from the envelope's 01 branch; on a
  scheme with no nonce, encrypt 0…0: success 1, 0, 1.
- `solutions/control.py` — no KDM query; read bytes 1–32 of an ordinary
  ciphertext: never a win.

A sample is not a proof. 0% against AES-GCM says these programs failed; it does
not prove AES-GCM is secure when it encrypts its own key.

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
