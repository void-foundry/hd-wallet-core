import { describe, it, expect } from 'vitest';
import { writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { runGenerate, runDerive, runSign, runExportXpub } from '../src/cli-handlers.js';
import {
  encryptKeystore,
  deriveAddressFromXpub,
  mnemonicToSeedSync,
  deriveKey,
  PrivateKey,
} from '../src/index.js';
import type { KdfParams } from '../src/index.js';

// Fast KDF params for test keystores — keeps suite sub-second
const fastParams: KdfParams = { N: 2, r: 1, p: 1, dkLen: 32 };

// MetaMask cross-check vector (from TDD spec §Section 3)
const METAMASK_MNEMONIC =
  'erosion alien occur share addict office hip pumpkin spoon egg drift supreme';
const METAMASK_ADDRESS = '0x079bdb5d78842b0fe6aa51cf1d8531fa2476ec9b';

// ──────────────────────────────────────────────────────────────────────────────
// Group 1 — runGenerate
// ──────────────────────────────────────────────────────────────────────────────
describe('Group 1 — runGenerate', () => {
  it('generates a 12-word mnemonic with real xprv and xpub', () => {
    const result = runGenerate({ words: 12 });
    expect(result.mnemonic.split(' ').length).toBe(12);
    expect(result.rootKey).toMatch(/^xprv/);
    expect(result.xpub).toMatch(/^xpub/);
    // Must NOT be the old stub all-zeros value
    expect(result.rootKey).not.toBe('0x' + '0'.repeat(64));
  });

  it('generates a 24-word mnemonic', () => {
    const result = runGenerate({ words: 24 });
    expect(result.mnemonic.split(' ').length).toBe(24);
  });
});

// ──────────────────────────────────────────────────────────────────────────────
// Group 2 — runDerive via mnemonic (MetaMask cross-check vector)
// ──────────────────────────────────────────────────────────────────────────────
describe('Group 2 — runDerive via mnemonic (MetaMask vector)', () => {
  it("derives the correct address at m/44'/60'/0'/0/0", () => {
    const result = runDerive({ mnemonic: METAMASK_MNEMONIC, index: 0 });
    expect(result.address.toLowerCase()).toBe(METAMASK_ADDRESS);
  });

  it('always redacts the private key in output', () => {
    const result = runDerive({ mnemonic: METAMASK_MNEMONIC, index: 0 });
    expect(result.privateKey).toBe('[REDACTED]');
  });
});

// ──────────────────────────────────────────────────────────────────────────────
// Group 3 — runDerive via keystore
// ──────────────────────────────────────────────────────────────────────────────
describe('Group 3 — runDerive via keystore', () => {
  let tmpDir: string;
  let tmpPath: string;

  // Set up a keystore with the MetaMask vector's index-0 private key
  it('derives the correct address from keystore at index 0', () => {
    tmpDir = mkdtempSync(join(tmpdir(), 'hd-wallet-test-'));
    tmpPath = join(tmpDir, 'wallet.keystore.json');

    const seed = mnemonicToSeedSync(METAMASK_MNEMONIC);
    const { privateKey } = deriveKey(seed, "m/44'/60'/0'/0/0");
    const keystoreBlob = encryptKeystore(privateKey, 'pw', fastParams);
    writeFileSync(tmpPath, JSON.stringify(keystoreBlob));

    try {
      const result = runDerive({
        keystore: tmpPath,
        password: 'pw',
        index: 0,
        kdfParams: fastParams,
      });
      expect(result.address.toLowerCase()).toBe(METAMASK_ADDRESS);
      expect(result.privateKey).toBe('[REDACTED]');
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

// ──────────────────────────────────────────────────────────────────────────────
// Group 4 — runSign via mnemonic
// ──────────────────────────────────────────────────────────────────────────────
describe('Group 4 — runSign via mnemonic', () => {
  const message = 'hello void-foundry';

  it('signer matches the MetaMask vector address', () => {
    const result = runSign({ mnemonic: METAMASK_MNEMONIC, message });
    expect(result.signer.toLowerCase()).toBe(METAMASK_ADDRESS);
  });

  it('signature has r, s, v fields with correct format', () => {
    const result = runSign({ mnemonic: METAMASK_MNEMONIC, message });
    // r and s are 0x-prefixed 64-char hex (32 bytes each)
    expect(result.signature.r).toMatch(/^0x[0-9a-f]{64}$/);
    expect(result.signature.s).toMatch(/^0x[0-9a-f]{64}$/);
    // v is 0 or 1 (raw recovery bit as returned by @void-foundry/crypto-utils@1.0.0)
    expect([0, 1, 27, 28]).toContain(result.signature.v);
  });

  it('compactSignature is 0x-prefixed and 132 chars (65 bytes)', () => {
    const result = runSign({ mnemonic: METAMASK_MNEMONIC, message });
    expect(result.compactSignature).toMatch(/^0x/);
    expect(result.compactSignature.length).toBe(132); // 0x + 64(r) + 64(s) + 2(v) = 132
  });

  it('result contains expected output fields', () => {
    const result = runSign({ mnemonic: METAMASK_MNEMONIC, message });
    expect(result).toHaveProperty('message', message);
    expect(result).toHaveProperty('path');
    expect(result).toHaveProperty('signer');
    expect(result).toHaveProperty('signature');
    expect(result).toHaveProperty('compactSignature');
  });
});

// ──────────────────────────────────────────────────────────────────────────────
// Group 5 — runExportXpub via mnemonic
// ──────────────────────────────────────────────────────────────────────────────
describe('Group 5 — runExportXpub via mnemonic', () => {
  it('exports an xpub that derives the correct address at index 0', () => {
    const result = runExportXpub({ mnemonic: METAMASK_MNEMONIC, account: 0 });
    expect(result.xpub).toMatch(/^xpub/);
    const derived = deriveAddressFromXpub(result.xpub, 0);
    expect(derived.value.toLowerCase()).toBe(METAMASK_ADDRESS);
  });

  it('returns the correct account and path', () => {
    const result = runExportXpub({ mnemonic: METAMASK_MNEMONIC, account: 0 });
    expect(result.account).toBe(0);
    expect(result.path).toBe("m/44'/60'/0'");
  });
});

// ──────────────────────────────────────────────────────────────────────────────
// Group 6 — Error paths
// ──────────────────────────────────────────────────────────────────────────────
describe('Group 6 — Error paths', () => {
  let tmpDir: string;
  let tmpGoodPath: string;

  it('throws when keystore file does not exist', async () => {
    await expect(async () =>
      runDerive({ keystore: '/nonexistent/path.keystore.json', password: 'pw' }),
    ).rejects.toThrow();
  });

  it('throws KeystoreDecryptError on wrong password', () => {
    // Create a valid keystore with known password
    tmpDir = mkdtempSync(join(tmpdir(), 'hd-wallet-err-test-'));
    tmpGoodPath = join(tmpDir, 'wallet.keystore.json');
    const pk = new PrivateKey('1'.repeat(64));
    const blob = encryptKeystore(pk, 'correct-password', fastParams);
    writeFileSync(tmpGoodPath, JSON.stringify(blob));

    try {
      expect(() =>
        runSign({
          keystore: tmpGoodPath,
          password: 'wrong-password',
          message: 'hi',
          kdfParams: fastParams,
        }),
      ).toThrow();
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('throws when neither --keystore nor --mnemonic is provided', () => {
    expect(() => runDerive({ index: 0 })).toThrow('Must provide --keystore or --mnemonic');
  });

  it('throws when --keystore is used with export-xpub', () => {
    expect(() => runExportXpub({ keystore: '/some/path.keystore.json', password: 'pw' })).toThrow(
      'Cannot derive xpub from a leaf keystore',
    );
  });

  it('throws on invalid mnemonic', () => {
    expect(() => runDerive({ mnemonic: 'invalid mnemonic phrase here' })).toThrow(
      'Invalid mnemonic',
    );
  });
});

// ──────────────────────────────────────────────────────────────────────────────
// Group 7 — runSign via keystore (covers the !resolved.fromMnemonic branch in runSign)
// ──────────────────────────────────────────────────────────────────────────────
describe('Group 7 — runSign via keystore', () => {
  it('signs via keystore and returns the correct signer address', () => {
    const tmpDir = mkdtempSync(join(tmpdir(), 'hd-wallet-sign-test-'));
    const tmpPath = join(tmpDir, 'wallet.keystore.json');

    const seed = mnemonicToSeedSync(METAMASK_MNEMONIC);
    const { privateKey } = deriveKey(seed, "m/44'/60'/0'/0/0");
    const keystoreBlob = encryptKeystore(privateKey, 'pw', fastParams);
    writeFileSync(tmpPath, JSON.stringify(keystoreBlob));

    try {
      const result = runSign({
        keystore: tmpPath,
        password: 'pw',
        message: 'hello from keystore',
        kdfParams: fastParams,
      });
      expect(result.signer.toLowerCase()).toBe(METAMASK_ADDRESS);
      expect(result.message).toBe('hello from keystore');
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

// ──────────────────────────────────────────────────────────────────────────────
// Group 8 — Sepolia (testnet) network branches
// ──────────────────────────────────────────────────────────────────────────────
describe('Group 8 — Sepolia network branches', () => {
  it('runGenerate with network=sepolia returns tprv root key', () => {
    const result = runGenerate({ words: 12, network: 'sepolia' });
    expect(result.mnemonic.split(' ').length).toBe(12);
    // testnet extended private key prefix is 'tprv'
    expect(result.rootKey).toMatch(/^tprv/);
  });

  it('runDerive with network=sepolia does not throw', () => {
    const result = runDerive({ mnemonic: METAMASK_MNEMONIC, index: 0, network: 'sepolia' });
    expect(result.address).toMatch(/^0x[0-9a-fA-F]{40}$/);
  });
});

// ──────────────────────────────────────────────────────────────────────────────
// Group 8 — runExportXpub error paths (missing mnemonic, invalid mnemonic)
// ──────────────────────────────────────────────────────────────────────────────
describe('Group 9 — runExportXpub error paths', () => {
  it('throws when neither --keystore nor --mnemonic is provided to export-xpub', () => {
    expect(() => runExportXpub({})).toThrow('Must provide --keystore or --mnemonic');
  });

  it('throws on invalid mnemonic passed to runExportXpub', () => {
    expect(() => runExportXpub({ mnemonic: 'invalid mnemonic phrase here' })).toThrow(
      'Invalid mnemonic',
    );
  });
});

// ──────────────────────────────────────────────────────────────────────────────
// Group 9 — stdinPassphrase branch (resolvePassphrase)
// ──────────────────────────────────────────────────────────────────────────────
describe('Group 10 — stdinPassphrase branch', () => {
  it('runDerive reads passphrase from stdin when stdinPassphrase=true', () => {
    // Use the injectable readStdin option to avoid touching /dev/stdin in tests
    const result = runDerive({
      mnemonic: METAMASK_MNEMONIC,
      stdinPassphrase: true,
      readStdin: () => '',
      index: 0,
    });
    // passphrase='' is the BIP-39 default — should still derive the MetaMask address
    expect(result.address.toLowerCase()).toBe(METAMASK_ADDRESS);
  });
});
