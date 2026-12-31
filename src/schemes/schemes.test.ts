import { createCipheriv } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { ctrXor, gcmOpen, gcmSeal, handle } from './aesgcm';
import { concat, equal, fromHex, hex, toHex, xor, zeros } from './bytes';
import { envelopeDecrypt, envelopeEncrypt, envelopeSegments } from './separating';
import { CTR, ENVELOPE, GCM, SCHEMES, XORPAD } from './schemes';
import { seededBytes } from '../testing/seeded';

/*
 * Known answers. Every vector below is copied from its specification, never
 * from this code's output, and each is longer than one AES block:
 *   - McGrew & Viega, "The Galois/Counter Mode of Operation (GCM)", test
 *     cases 15 and 16 (AES-256, 64- and 60-byte plaintexts; 16 with AAD) —
 *     the reference vectors NIST SP 800-38D points to.
 *   - NIST SP 800-38A, Appendix F.5.5, CTR-AES256.Encrypt (four blocks).
 * docs/kat-sources.md records where each was read.
 */
const K15 = hex('feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308');
const IV15 = hex('cafebabefacedbaddecaf888');
const P15 = hex('d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255');
const C15 = '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad';
const T15 = 'b094dac5d93471bdec1a502270e3cc6c';
const P16 = hex('d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39');
const A16 = hex('feedfacedeadbeeffeedfacedeadbeefabaddad2');
const C16 = '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662';
const T16 = '76fc6ece0f4e1768cddf8853bb2d551b';
const K_CTR = hex('603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4');
const IV_CTR = hex('f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff');
const P_CTR = hex('6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710');
const C_CTR = '601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c52b0930daa23de94ce87017ba2d84988ddfc9c58db67aada613c2dd08457941a6';

/** An independent AES-256-GCM (node:crypto / OpenSSL), for the envelope's GCM branch. */
function nodeGcm(key: Uint8Array, nonce: Uint8Array, m: Uint8Array): string {
  const c = createCipheriv('aes-256-gcm', key, nonce);
  const body = Buffer.concat([c.update(m), c.final()]);
  return body.toString('hex') + c.getAuthTag().toString('hex');
}

describe('KATs: AES-256-GCM and AES-256-CTR through WebCrypto', () => {
  it('GCM test case 15 (64-byte plaintext, four blocks): ciphertext and tag', async () => {
    const out = await gcmSeal(handle(K15), IV15, P15);
    expect(toHex(out)).toBe(C15 + T15);
    expect(toHex((await gcmOpen(handle(K15), IV15, out))!)).toBe(toHex(P15));
  });
  it('GCM test case 16 (60-byte plaintext with 20 bytes of AAD)', async () => {
    const out = await gcmSeal(handle(K15), IV15, P16, A16);
    expect(toHex(out)).toBe(C16 + T16);
  });
  it('GCM: one flipped bit anywhere in ciphertext or tag fails the tag check', async () => {
    const out = await gcmSeal(handle(K15), IV15, P15);
    for (const at of [0, 31, 63, 64, 79]) {
      const bad = out.slice();
      bad[at] ^= 1;
      expect(await gcmOpen(handle(K15), IV15, bad), `byte ${at}`).toBeNull();
    }
  });
  it('SP 800-38A F.5.5 CTR-AES256.Encrypt, four blocks', async () => {
    expect(toHex(await ctrXor(handle(K_CTR), IV_CTR, P_CTR))).toBe(C_CTR);
  });
});

describe('E′, the separating envelope (acceptance check A)', () => {
  it('1,000 seeded messages m ≠ k: 61 bytes, flag 00, decrypts to m, and the GCM part equals node:crypto’s AES-256-GCM', async () => {
    const random = seededBytes(7);
    for (let i = 0; i < 1000; i++) {
      const raw = random(32);
      const m = random(32);
      expect(equal(m, raw)).toBe(false);
      const k = handle(raw);
      const c = await envelopeEncrypt(k, m, random);
      expect(c.length).toBe(61);
      expect(c[0]).toBe(0x00);
      expect(toHex(c.subarray(13))).toBe(nodeGcm(raw, c.subarray(1, 13), m));
      const d = await envelopeDecrypt(k, c);
      expect(d.ok && d.branch === 'gcm' && equal(d.m, m)).toBe(true);
    }
  });
  it('E′_k(k) = 0x01 ‖ k ‖ 0^28, and it decrypts to k', async () => {
    const raw = hex('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f');
    const c = await envelopeEncrypt(handle(raw), raw.slice(), () => {
      throw new Error('the key branch draws no randomness');
    });
    expect(toHex(c)).toBe(`01${toHex(raw)}${'00'.repeat(28)}`);
    const d = await envelopeDecrypt(handle(raw), c);
    expect(d.ok && d.branch === 'key' && equal(d.m, raw)).toBe(true);
  });
  it('two encryptions of one message differ (a fresh nonce each time) and both decrypt', async () => {
    const random = seededBytes(3);
    const k = handle(random(32));
    const m = random(32);
    const a = await envelopeEncrypt(k, m, random);
    const b = await envelopeEncrypt(k, m, random);
    expect(equal(a, b)).toBe(false);
    for (const c of [a, b]) {
      const d = await envelopeDecrypt(k, c);
      expect(d.ok && equal(d.m, m)).toBe(true);
    }
  });
  it('the byte map labels flag, nonce, ciphertext and tag — or flag, key and padding — and covers all 61 bytes', async () => {
    const random = seededBytes(5);
    const raw = random(32);
    for (const m of [random(32), raw]) {
      const segs = envelopeSegments(await envelopeEncrypt(handle(raw), m, random));
      expect(segs[0].from).toBe(0);
      expect(segs.at(-1)!.to).toBe(61);
      for (let i = 1; i < segs.length; i++) expect(segs[i].from).toBe(segs[i - 1].to);
    }
  });
});

describe('FAIL-CLOSED: the envelope rejects every malformed ciphertext, naming why', () => {
  it('wrong length: 0, 60, 62 and 122 bytes', async () => {
    const k = handle(seededBytes(1)(32));
    for (const n of [0, 60, 62, 122]) expect(await envelopeDecrypt(k, zeros(n))).toEqual({ ok: false, reason: 'length' });
  });
  it('unknown flag: 02, 80, ff', async () => {
    const random = seededBytes(2);
    const k = handle(random(32));
    const c = await envelopeEncrypt(k, random(32), random);
    for (const f of [0x02, 0x80, 0xff]) {
      const bad = c.slice();
      bad[0] = f;
      expect(await envelopeDecrypt(k, bad)).toEqual({ ok: false, reason: 'flag' });
    }
  });
  it('flag 01 with a non-zero padding byte', async () => {
    const raw = seededBytes(4)(32);
    const c = concat(Uint8Array.of(1), raw, zeros(28));
    c[60] = 1;
    expect(await envelopeDecrypt(handle(raw), c)).toEqual({ ok: false, reason: 'padding' });
  });
  it('flag 00 with a changed byte: the GCM tag fails', async () => {
    const random = seededBytes(6);
    const k = handle(random(32));
    const c = await envelopeEncrypt(k, random(32), random);
    for (const at of [1, 12, 13, 44, 45, 60]) {
      const bad = c.slice();
      bad[at] ^= 0x80;
      expect(await envelopeDecrypt(k, bad), `byte ${at}`).toEqual({ ok: false, reason: 'tag' });
    }
  });
  it('encryption refuses keys and messages that are not 32 bytes', async () => {
    const k = handle(seededBytes(8)(32));
    await expect(envelopeEncrypt(k, zeros(31), seededBytes(9))).rejects.toThrow(/32 bytes/);
    expect(() => handle(zeros(16))).toThrow(/32-byte key/);
  });
  it('fromHex is strict: odd length or a non-hex digit is refused', () => {
    expect(fromHex('abc')).toBeNull();
    expect(fromHex('zz')).toBeNull();
    expect(toHex(fromHex(' 0aFF ')!)).toBe('0aff');
  });
});

describe('the four schemes behind one interface', () => {
  it('lengths 61, 60, 48, 32, and every scheme decrypts what it encrypts', async () => {
    const random = seededBytes(11);
    expect([ENVELOPE, GCM, CTR, XORPAD].map((s) => s.ctBytes)).toEqual([61, 60, 48, 32]);
    for (const s of Object.values(SCHEMES)) {
      for (let i = 0; i < 20; i++) {
        const k = handle(random(32));
        const m = random(32);
        const c = await s.encrypt(k, m, random);
        expect(c.length).toBe(s.ctBytes);
        const d = await s.decrypt(k, c);
        expect(d.ok && equal(d.m, m), s.id).toBe(true);
      }
    }
  });
  it('AES-GCM is nonce ‖ node:crypto GCM; AES-CTR is iv ‖ the keystream XOR; XOR pad is m ⊕ k', async () => {
    const random = seededBytes(12);
    const raw = random(32);
    const m = random(32);
    const g = await GCM.encrypt(handle(raw), m, random);
    expect(toHex(g.subarray(12))).toBe(nodeGcm(raw, g.subarray(0, 12), m));
    const c = await CTR.encrypt(handle(raw), m, random);
    const ctr = createCipheriv('aes-256-ctr', raw, c.subarray(0, 16));
    expect(toHex(c.subarray(16))).toBe(Buffer.concat([ctr.update(m), ctr.final()]).toString('hex'));
    expect(toHex(await XORPAD.encrypt(handle(raw), m, random))).toBe(toHex(xor(m, raw)));
  });
});
