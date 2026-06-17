import { describe, it, expect } from 'vitest';
import { HDKey } from '@scure/bip32';
import {
  MAINNET_VERSIONS,
  mnemonicToSeedSync,
  deriveKey,
  InvalidDerivationPathError,
} from '../src/index';
import { PrivateKey, privateKeyToAddress } from '@void-foundry/crypto-utils';

describe('BIP-32 Test Vector 1 — HDKey.fromMasterSeed', () => {
  const seedHex = '000102030405060708090a0b0c0d0e0f';
  const expectedXprv =
    'xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi';
  const expectedXpub =
    'xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8';
  const expectedM0HXprv =
    'xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7';

  it('chain m: xprv matches BIP-32 test vector 1', () => {
    const seed = Uint8Array.from(Buffer.from(seedHex, 'hex'));
    const master = HDKey.fromMasterSeed(seed, MAINNET_VERSIONS);
    expect(master.privateExtendedKey).toBe(expectedXprv);
  });

  it('chain m: xpub matches BIP-32 test vector 1', () => {
    const seed = Uint8Array.from(Buffer.from(seedHex, 'hex'));
    const master = HDKey.fromMasterSeed(seed, MAINNET_VERSIONS);
    expect(master.publicExtendedKey).toBe(expectedXpub);
  });

  it("chain m/0' (first hardened): xprv matches BIP-32 test vector 1", () => {
    const seed = Uint8Array.from(Buffer.from(seedHex, 'hex'));
    const child = HDKey.fromMasterSeed(seed, MAINNET_VERSIONS).derive("m/0'");
    expect(child.privateExtendedKey).toBe(expectedM0HXprv);
  });
});

describe('MetaMask cross-check vector (portfolio-unique)', () => {
  const PORTFOLIO_MNEMONIC =
    'erosion alien occur share addict office hip pumpkin spoon egg drift supreme';
  const EXPECTED_ADDRESS = '0x079bdb5d78842b0fe6aa51cf1d8531fa2476ec9b'; // lowercase

  it("hd-wallet-core derives the same address as MetaMask for path m/44'/60'/0'/0/0", () => {
    const seed = mnemonicToSeedSync(PORTFOLIO_MNEMONIC);
    const master = HDKey.fromMasterSeed(seed, MAINNET_VERSIONS);
    const child = master.derive("m/44'/60'/0'/0/0");
    expect(child.privateKey).not.toBeNull();
    expect(child.privateKey!.length).toBe(32);
    const pk = new PrivateKey(Buffer.from(child.privateKey!).toString('hex'));
    const derivedAddress = privateKeyToAddress(pk);
    expect(derivedAddress.value.toLowerCase()).toBe(EXPECTED_ADDRESS);
  });

  it('the portfolio mnemonic is NOT the BIP-39 zero-entropy phrase', () => {
    expect(PORTFOLIO_MNEMONIC).not.toContain('abandon abandon abandon');
  });

  it('the expected address matches lowercase 0x + 40 hex shape', () => {
    expect(EXPECTED_ADDRESS).toMatch(/^0x[0-9a-f]{40}$/);
    expect(EXPECTED_ADDRESS).toBe(EXPECTED_ADDRESS.toLowerCase());
  });
});

describe('deriveKey error paths', () => {
  it('throws InvalidDerivationPathError when path does not start with m/', () => {
    const mnemonic = 'erosion alien occur share addict office hip pumpkin spoon egg drift supreme';
    const seed = mnemonicToSeedSync(mnemonic);
    expect(() => deriveKey(seed, "44'/60'/0'/0/0")).toThrow(InvalidDerivationPathError);
  });
});

describe("deriveKey integration — path m/44'/60'/0'/0/0", () => {
  it('returns a complete DerivedKey object with real values', () => {
    const PORTFOLIO_MNEMONIC =
      'erosion alien occur share addict office hip pumpkin spoon egg drift supreme';
    const seed = mnemonicToSeedSync(PORTFOLIO_MNEMONIC);
    const result = deriveKey(seed, "m/44'/60'/0'/0/0");
    expect(result.privateKey).toBeInstanceOf(PrivateKey);
    expect(result.address.value).toMatch(/^0x[0-9a-fA-F]{40}$/);
    expect(result.address.value.toLowerCase()).toBe('0x079bdb5d78842b0fe6aa51cf1d8531fa2476ec9b');
    expect(result.publicKey).toMatch(/^0x[0-9a-fA-F]{66}$/); // compressed secp256k1 33 bytes = 66 hex
    expect(result.chainCode).toMatch(/^0x[0-9a-fA-F]{64}$/); // 32 bytes = 64 hex
    expect(result.path).toBe("m/44'/60'/0'/0/0");
    expect(result.index).toBe(0);
  });
});
