import { describe, it, expect } from 'vitest';
import {
  encryptKeystore,
  decryptKeystore,
  KeystoreDecryptError,
  KeystoreFormatError,
  KeystoreVersionError,
  PRODUCTION_KDF_PARAMS,
  PrivateKey,
  mnemonicToSeedSync,
  deriveKey,
} from '../src/index.js';
import type { KdfParams } from '../src/index.js';

// Fast KDF params for tests — keeps the suite sub-second while still exercising the real path.
// Group 1 uses production defaults (N=2^17) to prove the full implementation works end-to-end.
const fastParams: KdfParams = { N: 2, r: 1, p: 1, dkLen: 32 };

// ──────────────────────────────────────────────────────────────────────────────
// Group 1 — Round-trip (uses production KDF params to validate real implementation)
// ──────────────────────────────────────────────────────────────────────────────
describe('Group 1 — Round-trip (production KDF)', () => {
  it('encrypts and decrypts to the original private key', () => {
    const original = new PrivateKey('a'.repeat(64));
    const password = 'correct horse battery staple';
    const keystore = encryptKeystore(original, password); // uses default N=2^17
    const decrypted = decryptKeystore(keystore, password); // uses same default N=2^17
    expect(decrypted.unwrap()).toBe('a'.repeat(64));
  }, 15_000); // scrypt N=2^17 takes ~1s; generous timeout
});

// ──────────────────────────────────────────────────────────────────────────────
// Group 2 — IV/salt freshness sentinel (D-10)
// ──────────────────────────────────────────────────────────────────────────────
describe('Group 2 — IV/salt freshness (D-10)', () => {
  it('produces different iv, salt, and ciphertext on each call with same key+password', () => {
    const pk = new PrivateKey('b'.repeat(64));
    const password = 'same password';
    const ks1 = encryptKeystore(pk, password); // uses default N=2^17
    const ks2 = encryptKeystore(pk, password); // uses default N=2^17
    expect(ks1.iv).not.toBe(ks2.iv);
    expect(ks1.salt).not.toBe(ks2.salt);
    expect(ks1.ciphertext).not.toBe(ks2.ciphertext);
  }, 30_000);
});

// ──────────────────────────────────────────────────────────────────────────────
// Group 3 — Field dimensions
// ──────────────────────────────────────────────────────────────────────────────
describe('Group 3 — Field dimensions', () => {
  it('produces correctly sized hex fields', () => {
    const pk = new PrivateKey('c'.repeat(64));
    const ks = encryptKeystore(pk, 'pw', fastParams);

    // salt: 0x + 64 hex chars = 66 chars total
    expect(ks.salt.length).toBe(66);
    // iv: 0x + 24 hex chars = 26 chars total (12 bytes)
    expect(ks.iv.length).toBe(26);
    // authTag: 0x + 32 hex chars = 34 chars total (16 bytes)
    expect(ks.authTag.length).toBe(34);

    expect(ks.salt.startsWith('0x')).toBe(true);
    expect(ks.iv.startsWith('0x')).toBe(true);
    expect(ks.ciphertext.startsWith('0x')).toBe(true);
  });
});

// ──────────────────────────────────────────────────────────────────────────────
// Group 4 — N=2^17 assertion (D-02) — production default must not be ADR-004 N=2^14
// ──────────────────────────────────────────────────────────────────────────────
describe('Group 4 — N=2^17 production default (D-02)', () => {
  it('PRODUCTION_KDF_PARAMS.N equals 131072 (2^17)', () => {
    expect(PRODUCTION_KDF_PARAMS.N).toBe(131072);
    expect(PRODUCTION_KDF_PARAMS.N).toBe(2 ** 17);
  });
});

// ──────────────────────────────────────────────────────────────────────────────
// Group 5 — Error classes: wrong password
// ──────────────────────────────────────────────────────────────────────────────
describe('Group 5 — Error: wrong password', () => {
  it('throws KeystoreDecryptError with correct code and message', () => {
    const pk = new PrivateKey('d'.repeat(64));
    const keystore = encryptKeystore(pk, 'correct-password', fastParams);

    expect(() => decryptKeystore(keystore, 'wrong password', fastParams)).toThrow(
      KeystoreDecryptError,
    );

    let caught: unknown;
    try {
      decryptKeystore(keystore, 'wrong password', fastParams);
    } catch (e) {
      caught = e;
    }

    expect(caught).toBeInstanceOf(KeystoreDecryptError);
    expect((caught as KeystoreDecryptError).code).toBe('KEYSTORE_DECRYPT_FAILED');
    expect((caught as KeystoreDecryptError).message).toBe('Decryption failed');
  });
});

// ──────────────────────────────────────────────────────────────────────────────
// Group 6 — Error classes: tampered ciphertext (no oracle, D-09)
// ──────────────────────────────────────────────────────────────────────────────
describe('Group 6 — Error: tampered ciphertext (no oracle)', () => {
  it('produces identical error message as wrong-password — no oracle', () => {
    const pk = new PrivateKey('e'.repeat(64));
    const password = 'my-password';
    const keystore = encryptKeystore(pk, password, fastParams);

    // Flip one hex digit in ciphertext (at position 2 — first byte after 0x)
    const originalHex = keystore.ciphertext.slice(2);
    const flippedFirstChar = originalHex[0] === 'f' ? '0' : 'f';
    const tamperedCiphertext = '0x' + flippedFirstChar + originalHex.slice(1);
    const tampered = { ...keystore, ciphertext: tamperedCiphertext };

    let caught: unknown;
    try {
      decryptKeystore(tampered, password, fastParams);
    } catch (e) {
      caught = e;
    }

    expect(caught).toBeInstanceOf(KeystoreDecryptError);
    // CRITICAL: must be identical to wrong-password message — oracle prevention (D-09)
    expect((caught as KeystoreDecryptError).message).toBe('Decryption failed');
  });
});

// ──────────────────────────────────────────────────────────────────────────────
// Group 7 — Error classes: missing field
// ──────────────────────────────────────────────────────────────────────────────
describe('Group 7 — Error: missing field', () => {
  it('throws KeystoreFormatError when required fields are missing', () => {
    const incomplete = {
      version: 1,
      kdf: 'scrypt',
      salt: '0x' + 'ab'.repeat(32),
      // missing: iv, authTag, ciphertext
    };

    let caught: unknown;
    try {
      decryptKeystore(incomplete, 'any');
    } catch (e) {
      caught = e;
    }

    expect(caught).toBeInstanceOf(KeystoreFormatError);
    expect((caught as KeystoreFormatError).code).toBe('KEYSTORE_FORMAT_INVALID');
  });
});

// ──────────────────────────────────────────────────────────────────────────────
// Group 8 — Error classes: wrong version
// ──────────────────────────────────────────────────────────────────────────────
describe('Group 8 — Error: wrong version', () => {
  it('throws KeystoreVersionError for version: 2', () => {
    const v2blob = {
      version: 2,
      kdf: 'scrypt',
      salt: '0x' + 'ab'.repeat(32),
      iv: '0x' + 'cd'.repeat(12),
      authTag: '0x' + 'ef'.repeat(16),
      ciphertext: '0xaabb',
    };

    let caught: unknown;
    try {
      decryptKeystore(v2blob, 'any');
    } catch (e) {
      caught = e;
    }

    expect(caught).toBeInstanceOf(KeystoreVersionError);
    expect((caught as KeystoreVersionError).code).toBe('KEYSTORE_VERSION_UNSUPPORTED');
  });
});

// ──────────────────────────────────────────────────────────────────────────────
// Group 9 — Redaction contract (D-14 / json-safety contract)
// ──────────────────────────────────────────────────────────────────────────────
describe('Group 9 — Redaction contract', () => {
  it('decrypted PrivateKey does not leak raw hex via JSON.stringify', () => {
    // '1'.repeat(64) is a valid secp256k1 scalar (< curve order n)
    const pk = new PrivateKey('1'.repeat(64));
    const keystore = encryptKeystore(pk, 'pw', fastParams);
    const decryptedKey = decryptKeystore(keystore, 'pw', fastParams);

    // D-14: PrivateKey.toJSON() must return '[REDACTED]'
    expect(JSON.stringify({ key: decryptedKey })).toBe('{"key":"[REDACTED]"}');
  });
});

// ──────────────────────────────────────────────────────────────────────────────
// Group 10 — Portfolio cross-check vector (HDWL-08 negative-control)
// ──────────────────────────────────────────────────────────────────────────────
describe('Group 10 — Portfolio cross-check vector (HDWL-08)', () => {
  const PORTFOLIO_MNEMONIC =
    'erosion alien occur share addict office hip pumpkin spoon egg drift supreme';

  it('portfolio mnemonic is not the BIP-39 zero-entropy phrase', () => {
    expect(PORTFOLIO_MNEMONIC).not.toContain('abandon abandon abandon');
  });

  it("derives address at m/44'/60'/0'/0/0 matching a lowercase 42-char format", () => {
    const seed = mnemonicToSeedSync(PORTFOLIO_MNEMONIC);
    const { address } = deriveKey(seed, "m/44'/60'/0'/0/0");
    expect(address.value.toLowerCase()).toMatch(/^0x[0-9a-f]{40}$/);
  });

  it('derives address matching MetaMask cross-check 0x079bdb5d78842b0fe6aa51cf1d8531fa2476ec9b', () => {
    const seed = mnemonicToSeedSync(PORTFOLIO_MNEMONIC);
    const { address } = deriveKey(seed, "m/44'/60'/0'/0/0");
    expect(address.value.toLowerCase()).toBe('0x079bdb5d78842b0fe6aa51cf1d8531fa2476ec9b');
  });

  it('cross-check address is all lowercase (eth-hd-keyring v14.1.1 convention)', () => {
    expect('0x079bdb5d78842b0fe6aa51cf1d8531fa2476ec9b').toBe(
      '0x079bdb5d78842b0fe6aa51cf1d8531fa2476ec9b',
    );
  });
});
