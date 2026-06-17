import { describe, it, expect } from 'vitest';
import {
  mnemonicToSeedSync,
  exportXpub,
  deriveAddressFromXpub,
  deriveKey,
  fromXpub,
  MAINNET_VERSIONS,
  InvalidDerivationPathError,
} from '../src/index';
import { HDKey } from '@scure/bip32';

describe('xpub watch-only wallet (HDWL-05)', () => {
  const PORTFOLIO_MNEMONIC =
    'erosion alien occur share addict office hip pumpkin spoon egg drift supreme';

  it('exportXpub returns a Base58Check xpub string (xpub...)', () => {
    const seed = mnemonicToSeedSync(PORTFOLIO_MNEMONIC);
    const xpub = exportXpub(seed, 0);
    expect(xpub).toMatch(/^xpub/);
    expect(xpub.length).toBeGreaterThan(100);
  });

  it('HDKey.fromExtendedKey of exported xpub has null privateKey', () => {
    const seed = mnemonicToSeedSync(PORTFOLIO_MNEMONIC);
    const xpub = exportXpub(seed, 0);
    const watchKey = HDKey.fromExtendedKey(xpub);
    expect(watchKey.privateKey).toBeNull();
    expect(watchKey.publicKey).not.toBeNull();
  });

  it("addresses from xpub (m/0/n) match addresses from full BIP-44 path (m/44'/60'/0'/0/n)", () => {
    const seed = mnemonicToSeedSync(PORTFOLIO_MNEMONIC);
    const xpub = exportXpub(seed, 0);

    for (let i = 0; i < 3; i++) {
      // Address from full path (private key derivation)
      const fullDerived = deriveKey(seed, `m/44'/60'/0'/0/${i}`);
      const fullAddress = fullDerived.address.value.toLowerCase();

      // Address from xpub (public-only derivation)
      const xpubAddress = deriveAddressFromXpub(xpub, i).value.toLowerCase();

      expect(xpubAddress).toBe(fullAddress);
    }
  });

  it('deriveAddressFromXpub returns EIP-55 checksummed address', () => {
    const seed = mnemonicToSeedSync(PORTFOLIO_MNEMONIC);
    const xpub = exportXpub(seed, 0);
    const addr = deriveAddressFromXpub(xpub, 0);
    expect(addr.value).toMatch(/^0x[0-9a-fA-F]{40}$/);
  });

  it('hardened derivation from xpub throws', () => {
    const seed = mnemonicToSeedSync(PORTFOLIO_MNEMONIC);
    const xpub = exportXpub(seed, 0);
    const watchKey = HDKey.fromExtendedKey(xpub);
    // m/0' is hardened — must throw because no private key
    expect(() => watchKey.derive("m/0'")).toThrow();
  });
});

describe('fromXpub defensive guard (private key material)', () => {
  const PORTFOLIO_MNEMONIC =
    'erosion alien occur share addict office hip pumpkin spoon egg drift supreme';

  it('fromXpub throws InvalidDerivationPathError when passed an xprv (private key material present)', () => {
    const seed = mnemonicToSeedSync(PORTFOLIO_MNEMONIC);
    const master = HDKey.fromMasterSeed(seed, MAINNET_VERSIONS);
    const accountKey = master.derive("m/44'/60'/0'");
    // xprv contains private key material — fromXpub must reject it
    const xprv = accountKey.privateExtendedKey!;
    expect(() => fromXpub(xprv)).toThrow(InvalidDerivationPathError);
  });
});
