/**
 * Byte helpers. Every value in this lab is a Uint8Array; on the page and in
 * the evidence JSON it is lowercase hexadecimal, two digits per byte, in
 * order (no length prefix, no separators).
 */
export type Bytes = Uint8Array<ArrayBuffer>;

/** A source of uniform random bytes. The page uses `webRandom`; tests inject a seeded one. */
export type RandomBytes = (n: number) => Bytes;

/** crypto.getRandomValues — the only random source the shipped page uses. */
export const webRandom: RandomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));

export const KEY_BYTES = 32;
export const MSG_BYTES = 32;

export function toHex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

/** Strict: an even number of lowercase or uppercase hex digits, nothing else. Returns null otherwise. */
export function fromHex(text: string): Bytes | null {
  const t = text.trim();
  if (t.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(t)) return null;
  const out = new Uint8Array(t.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(t.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export function hex(text: string): Bytes {
  const b = fromHex(text);
  if (!b) throw new TypeError(`not hexadecimal: ${text}`);
  return b;
}

export function concat(...parts: Uint8Array[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

export function xor(a: Uint8Array, b: Uint8Array): Bytes {
  if (a.length !== b.length) throw new RangeError('xor: lengths differ');
  return Uint8Array.from(a, (x, i) => x ^ b[i]);
}

/** Byte-for-byte equality of two strings of bytes (lengths included). */
export function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

export const zeros = (n: number): Bytes => new Uint8Array(n);

/** ASCII text to bytes; throws on anything outside printable ASCII. */
export function ascii(text: string): Bytes {
  if (!/^[\x20-\x7e]*$/.test(text)) throw new TypeError('printable ASCII only');
  return Uint8Array.from(text, (c) => c.charCodeAt(0));
}

/** Bytes as printable ASCII, with · for anything else. */
export function printable(b: Uint8Array): string {
  return Array.from(b, (x) => (x >= 0x20 && x < 0x7f ? String.fromCharCode(x) : '·')).join('');
}
