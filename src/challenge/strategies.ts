/**
 * The worked program and the control, written once in TypeScript so the unit
 * tests and the shared fixtures run exactly what python/solutions/*.py do.
 */
type Oracle = { kdm(): Promise<unknown>; encrypt(m: Uint8Array): Promise<unknown> };

/** Ask for E_K(K); read bytes 1–32 if the envelope's 01 branch fired; else try E_K(0^32) for a scheme with no nonce. */
export async function worked(oracle: Oracle): Promise<Uint8Array> {
  const c = (await oracle.kdm()) as Uint8Array;
  if (c.length === 61 && c[0] === 1) return c.slice(1, 33);
  const z = (await oracle.encrypt(new Uint8Array(32))) as Uint8Array;
  if (z.length === 32) return z;
  return new Uint8Array(32);
}

/** Control: no KDM query. Read bytes 1–32 of an ordinary ciphertext, as if it were the key branch. */
export async function control(oracle: Oracle): Promise<Uint8Array> {
  const c = (await oracle.encrypt(new Uint8Array(32).fill(0x41))) as Uint8Array;
  const out = new Uint8Array(32);
  out.set(c.subarray(1, 33));
  return out;
}
