import { describe, it, expect } from 'vitest';
import { PrivateKey } from '@void-foundry/crypto-utils';

const VALID_HEX = 'a'.repeat(64);

describe('JSON serialization safety — phase success criterion 2', () => {
  it('JSON.stringify of a wallet object does not expose a 64-char hex private key', () => {
    const wallet = {
      index: 0,
      path: "m/44'/60'/0'/0/0",
      privateKey: new PrivateKey(VALID_HEX),
      address: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed',
    };
    const serialized = JSON.stringify(wallet);
    expect(serialized).not.toMatch(/[0-9a-f]{64}/i);
    expect(serialized).toContain('[REDACTED]');
  });

  it('spread of an object containing PrivateKey does not expose raw key', () => {
    const pk = new PrivateKey(VALID_HEX);
    const leaked = { ...{ pk } };
    const json = JSON.stringify(leaked);
    expect(json).not.toMatch(/[0-9a-f]{64}/i);
    expect(json).toContain('[REDACTED]');
  });

  it('Object.assign of PrivateKey does not expose raw key', () => {
    const pk = new PrivateKey(VALID_HEX);
    const leaked = Object.assign({}, { pk });
    const json = JSON.stringify(leaked);
    expect(json).not.toMatch(/[0-9a-f]{64}/i);
    expect(json).toContain('[REDACTED]');
  });

  it('deeply nested PrivateKey does not expose raw key', () => {
    const wallet = {
      account: 0,
      keys: {
        primary: new PrivateKey(VALID_HEX),
        backup: new PrivateKey('b'.repeat(64)),
      },
    };
    const json = JSON.stringify(wallet);
    expect(json).not.toMatch(/[0-9a-f]{64}/i);
  });
});
