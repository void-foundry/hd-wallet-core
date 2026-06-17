/**
 * Defensive guard coverage — hits the library-internal null checks in deriveKey
 * and deriveAddressFromXpub that are unreachable through normal @scure/bip32 usage.
 * These guards exist as safety nets if bip32 is swapped or a path somehow returns
 * a partial HDKey. We mock HDKey.prototype.derive to return incomplete objects.
 */
import { describe, it, expect, vi, afterEach } from 'vitest';
import { HDKey } from '@scure/bip32';
import {
  deriveKey,
  deriveAddressFromXpub,
  exportXpub,
  mnemonicToSeedSync,
  InvalidDerivationPathError,
  MAINNET_VERSIONS,
} from '../src/index.js';

const PORTFOLIO_MNEMONIC =
  'erosion alien occur share addict office hip pumpkin spoon egg drift supreme';

afterEach(() => {
  vi.restoreAllMocks();
});

describe('deriveKey defensive guards (mocked HDKey.derive)', () => {
  it('throws InvalidDerivationPathError when derived child has no privateKey', () => {
    const seed = mnemonicToSeedSync(PORTFOLIO_MNEMONIC);
    vi.spyOn(HDKey.prototype, 'derive').mockReturnValue({
      privateKey: null,
      publicKey: new Uint8Array(33),
      chainCode: new Uint8Array(32),
      index: 0,
    } as unknown as HDKey);

    expect(() => deriveKey(seed, "m/44'/60'/0'/0/0")).toThrow(InvalidDerivationPathError);
  });

  it('throws InvalidDerivationPathError when derived child has no publicKey', () => {
    const seed = mnemonicToSeedSync(PORTFOLIO_MNEMONIC);
    vi.spyOn(HDKey.prototype, 'derive').mockReturnValue({
      privateKey: new Uint8Array(32),
      publicKey: null,
      chainCode: new Uint8Array(32),
      index: 0,
    } as unknown as HDKey);

    expect(() => deriveKey(seed, "m/44'/60'/0'/0/0")).toThrow(InvalidDerivationPathError);
  });

  it('throws InvalidDerivationPathError when derived child has no chainCode', () => {
    const seed = mnemonicToSeedSync(PORTFOLIO_MNEMONIC);
    vi.spyOn(HDKey.prototype, 'derive').mockReturnValue({
      privateKey: new Uint8Array(32),
      publicKey: new Uint8Array(33),
      chainCode: null,
      index: 0,
    } as unknown as HDKey);

    expect(() => deriveKey(seed, "m/44'/60'/0'/0/0")).toThrow(InvalidDerivationPathError);
  });
});

describe('deriveAddressFromXpub defensive guard (mocked HDKey.derive)', () => {
  it('throws InvalidDerivationPathError when xpub child has no publicKey', () => {
    const seed = mnemonicToSeedSync(PORTFOLIO_MNEMONIC);
    const xpub = exportXpub(seed, 0);

    vi.spyOn(HDKey.prototype, 'derive').mockReturnValue({
      privateKey: null,
      publicKey: null,
      chainCode: new Uint8Array(32),
      index: 0,
    } as unknown as HDKey);

    expect(() => deriveAddressFromXpub(xpub, 0)).toThrow(InvalidDerivationPathError);
  });
});
