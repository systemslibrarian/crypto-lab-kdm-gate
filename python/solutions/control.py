def recover(oracle) -> bytes:
    # Control: no KDM query. Read bytes 1-32 of an ordinary ciphertext,
    # as if it had taken the envelope's key branch.
    c = oracle.encrypt(b"A" * 32)
    return (c[1:33] + bytes(32))[:32]
