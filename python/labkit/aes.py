"""AES-256 and AES-256-GCM in plain Python, written for this kit from FIPS 197 and NIST SP 800-38D.

Python's standard library has no AES, and the page runs AES through WebCrypto. This is a
second, independent implementation: the kit's tests check it against the GCM reference test
case 15 (McGrew and Viega; the vectors SP 800-38D points to) and against ciphertexts the page
recorded in fixtures/cases.json. It is slow and not constant-time: a teaching mirror only.
"""

import hmac

SBOX = [0] * 256


def _build_sbox():
    # S(x) = affine(x^-1) over GF(2^8) with the AES polynomial x^8 + x^4 + x^3 + x + 1 (FIPS 197, 5.1.1).
    p = q = 1
    SBOX[0] = 0x63
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        rot = lambda v, s: ((v << s) | (v >> (8 - s))) & 0xFF
        SBOX[p] = q ^ rot(q, 1) ^ rot(q, 2) ^ rot(q, 3) ^ rot(q, 4) ^ 0x63
        if p == 1:
            break


_build_sbox()


def _xtime(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def expand_key(key):
    """AES-256 key expansion: 15 round keys of 16 bytes (FIPS 197, 5.2)."""
    if len(key) != 32:
        raise ValueError("AES-256 needs a 32-byte key")
    w = [list(key[4 * i:4 * i + 4]) for i in range(8)]
    rcon = 1
    for i in range(8, 60):
        t = list(w[i - 1])
        if i % 8 == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        elif i % 8 == 4:
            t = [SBOX[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i - 8], t)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(15)]


def encrypt_block(round_keys, block):
    """One AES-256 block encryption (FIPS 197, 5.1): state as 16 bytes in column order."""
    s = [b ^ k for b, k in zip(block, round_keys[0])]
    for r in range(1, 15):
        s = [SBOX[b] for b in s]
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]  # ShiftRows
        if r != 14:
            out = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                t = a[0] ^ a[1] ^ a[2] ^ a[3]
                out += [a[i] ^ t ^ _xtime(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
            s = out
        s = [b ^ k for b, k in zip(s, round_keys[r])]
    return bytes(s)


R_POLY = 0xE1 << 120


def _gmul(x, y):
    """Multiplication in GF(2^128) with GCM's bit order (SP 800-38D, 6.3)."""
    z, v = 0, y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        v = (v >> 1) ^ R_POLY if v & 1 else v >> 1
    return z


def _ghash(h, data):
    y = 0
    for i in range(0, len(data), 16):
        y = _gmul(y ^ int.from_bytes(data[i:i + 16], "big"), h)
    return y


def _pad16(data):
    return data + bytes(-len(data) % 16)


def _ctr(round_keys, j0, data):
    out = bytearray()
    counter = int.from_bytes(j0[12:], "big")
    for i in range(0, len(data), 16):
        counter = (counter + 1) & 0xFFFFFFFF
        ks = encrypt_block(round_keys, j0[:12] + counter.to_bytes(4, "big"))
        out += bytes(a ^ b for a, b in zip(data[i:i + 16], ks))
    return bytes(out)


def gcm_seal(key, nonce, plaintext, aad=b""):
    """AES-256-GCM with a 96-bit nonce: ciphertext followed by the 16-byte tag."""
    if len(nonce) != 12:
        raise ValueError("GCM nonce must be 12 bytes")
    rk = expand_key(key)
    h = int.from_bytes(encrypt_block(rk, bytes(16)), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    c = _ctr(rk, j0, plaintext)
    lengths = (8 * len(aad)).to_bytes(8, "big") + (8 * len(c)).to_bytes(8, "big")
    s = _ghash(h, _pad16(aad) + _pad16(c) + lengths)
    tag = bytes(a ^ b for a, b in zip(s.to_bytes(16, "big"), encrypt_block(rk, j0)))
    return c + tag


def gcm_open(key, nonce, sealed, aad=b""):
    """The plaintext, or None when the tag does not verify."""
    if len(nonce) != 12 or len(sealed) < 16:
        return None
    c, tag = sealed[:-16], sealed[-16:]
    rk = expand_key(key)
    h = int.from_bytes(encrypt_block(rk, bytes(16)), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    lengths = (8 * len(aad)).to_bytes(8, "big") + (8 * len(c)).to_bytes(8, "big")
    s = _ghash(h, _pad16(aad) + _pad16(c) + lengths)
    good = bytes(a ^ b for a, b in zip(s.to_bytes(16, "big"), encrypt_block(rk, j0)))
    if not hmac.compare_digest(good, tag):
        return None
    return _ctr(rk, j0, c)
