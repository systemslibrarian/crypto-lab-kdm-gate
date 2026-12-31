import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { DEFAULT_RANDOM, randomBit } from './rng';
import { webRandom } from './schemes/bytes';

describe('Randomness (batch requirement 3)', () => {
  it('the shipped default random source is crypto.getRandomValues', () => {
    expect(DEFAULT_RANDOM).toBe(webRandom);
    const spy = vi.spyOn(crypto, 'getRandomValues');
    const b = DEFAULT_RANDOM(32);
    expect(b.length).toBe(32);
    expect([0, 1]).toContain(randomBit(DEFAULT_RANDOM));
    expect(spy).toHaveBeenCalledTimes(2);
    spy.mockRestore();
  });
  it('no UI module, game module or worker imports the seeded test generator or Math.random', () => {
    for (const dir of ['ui', 'games', 'schemes', 'challenge']) {
      for (const f of readdirSync(join(__dirname, dir)).filter((n) => !n.endsWith('.test.ts'))) {
        expect(readFileSync(join(__dirname, dir, f), 'utf8'), `${dir}/${f}`).not.toMatch(/testing\/seeded|Math\.random/);
      }
    }
    expect(readFileSync(join(__dirname, 'main.ts'), 'utf8')).not.toMatch(/testing\/seeded|Math\.random/);
  });
});
