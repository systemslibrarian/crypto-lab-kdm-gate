# Known-answer test sources

Every vector in the tests was copied from its specification, read on 2026-12-31
from the publisher's PDF, never from this lab's output. Each is longer than one
AES block.

| Vector | Where it was read | Used in |
|---|---|---|
| AES-256-GCM, test case 15: K = `feffe992…×2`, IV `cafebabefacedbaddecaf888`, 64-byte P, C and T = `b094dac5d93471bdec1a502270e3cc6c` | McGrew and Viega, “The Galois/Counter Mode of Operation (GCM)”, the submission to NIST that SP 800-38D builds on, test cases section (csrc.nist.gov mirror, gcm-spec.pdf, p. 38) | `src/schemes/schemes.test.ts`; `python/tests/test_kit.py`; `python/fixtures/cases.json` (`gcmTestCase15`) |
| AES-256-GCM, test case 16: same key and IV, 60-byte P, 20-byte AAD, T = `76fc6ece0f4e1768cddf8853bb2d551b` | same document, p. 38–39 | `src/schemes/schemes.test.ts` |
| AES-256-CTR, four blocks: K = `603deb10…dff4`, initial counter `f0f1…feff` | NIST SP 800-38A, Appendix F.5.5 CTR-AES256.Encrypt (p. 57) | `src/schemes/schemes.test.ts` |
| AES-256 block, three blocks (ECB): same key | NIST SP 800-38A, Appendix F.1.5 ECB-AES256.Encrypt | `python/tests/test_kit.py` (the pure-Python AES) |

Independent second routes, beside the vectors: the envelope's GCM part and the
AES-GCM scheme are compared with `node:crypto` (OpenSSL) for 1,000 seeded
messages; AES-CTR with `node:crypto`'s `aes-256-ctr`; the Python kit rebuilds
every reply in `python/fixtures/cases.json` with its own AES-256-GCM.
