def recover(oracle) -> bytes:
    # The one query the chosen-plaintext game never allows: the key, encrypted under itself.
    c = oracle.kdm()
    if len(c) == 61 and c[0] == 1:
        # The envelope's 01 branch: flag, then the key in clear, then 28 zero bytes.
        return c[1:33]
    # A scheme with no nonce and no tag: E(0...0) is the key itself.
    z = oracle.encrypt(bytes(32))
    if len(z) == 32:
        return z
    # Nothing to read: guess.
    return bytes(32)
