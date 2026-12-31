def recover(oracle) -> bytes:
    # oracle.kdm() -> E_K(K): the key encrypted under itself (bytes). Once per game.
    # oracle.encrypt(m) -> E_K(m) for a 32-byte message m (bytes). Up to 4 times.
    # Ciphertext lengths tell you the scheme:
    #   61 bytes: E' = flag (1) + nonce (12) + AES-GCM (32) + tag (16), or flag 01 + key + 28 zero bytes
    #   60 bytes: AES-256-GCM = nonce (12) + ciphertext (32) + tag (16)
    #   32 bytes: XOR pad = m XOR K
    c = oracle.kdm()
    # TODO: recover the 32-byte key K. This guesses all zeros.
    return bytes(32)
