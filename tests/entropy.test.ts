import { describe, expect, it } from 'vitest';
import { shannonEntropy } from '../src/detection/entropy.js';

describe('shannonEntropy', () => {
  it('returns 0 for an empty string', () => {
    expect(shannonEntropy('')).toBe(0);
  });

  it('returns 0 for a string of a single repeated character', () => {
    expect(shannonEntropy('aaaaaaaaaa')).toBe(0);
  });

  it('gives high entropy to a random-looking mixed-case alphanumeric string', () => {
    const entropy = shannonEntropy('aB3x9Qz7Lm2Kp8Rt');
    expect(entropy).toBeGreaterThan(3.5);
  });

  it('gives low entropy to an obviously placeholder-style string', () => {
    const entropy = shannonEntropy('EXAMPLEEXAMPLEEXAMPLE');
    expect(entropy).toBeLessThan(3.0);
  });
});
