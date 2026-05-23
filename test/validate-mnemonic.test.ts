import { describe, it, expect } from 'vitest';
import { validateMnemonic } from '../src/index';

describe('validateMnemonic', () => {
  it('accepts a valid 12-word BIP-39 mnemonic', () => {
    const valid = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
    expect(validateMnemonic(valid)).toBe(true);
  });

  it('rejects a mnemonic with an unknown word', () => {
    const bad = 'foo abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
    expect(validateMnemonic(bad)).toBe(false);
  });

  it('rejects a mnemonic with bad checksum', () => {
    const badChecksum = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon';
    expect(validateMnemonic(badChecksum)).toBe(false);
  });
});
