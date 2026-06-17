import {
  generateMnemonic as scureGenerateMnemonic,
  validateMnemonic as scureValidateMnemonic,
  mnemonicToSeed as scureMnemonicToSeed,
  mnemonicToSeedSync as scureMnemonicToSeedSync,
  entropyToMnemonic as scureEntropyToMnemonic,
} from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { HDKey } from '@scure/bip32';
import {
  PrivateKey,
  Address,
  privateKeyToAddress,
  publicKeyToAddress,
} from '@void-foundry/crypto-utils';
import type { HexString } from '@void-foundry/crypto-utils';

// Re-export crypto-utils types and helpers so consumers don't need a separate import
export {
  PrivateKey,
  Address,
  privateKeyToAddress,
  publicKeyToAddress,
} from '@void-foundry/crypto-utils';
export type { HexString } from '@void-foundry/crypto-utils';

export class InvalidMnemonicError extends Error {}
export class InvalidKeystoreError extends Error {}
export class InvalidDerivationPathError extends Error {}

export const MAINNET_VERSIONS = { private: 0x0488ade4, public: 0x0488b21e } as const;
export const TESTNET_VERSIONS = { private: 0x04358394, public: 0x043587cf } as const;

export function generateMnemonic(words: 12 | 24 = 12): string {
  const strength = words === 24 ? 256 : 128;
  return scureGenerateMnemonic(wordlist, strength);
}

export function mnemonicToSeedSync(mnemonic: string, passphrase = ''): Uint8Array {
  if (!validateMnemonic(mnemonic)) throw new InvalidMnemonicError('Invalid or misspelled mnemonic');
  return scureMnemonicToSeedSync(mnemonic, passphrase);
}

export function mnemonicToSeed(mnemonic: string, passphrase = ''): Promise<Uint8Array> {
  if (!validateMnemonic(mnemonic)) throw new InvalidMnemonicError('Invalid or misspelled mnemonic');
  return scureMnemonicToSeed(mnemonic, passphrase);
}

export function validateMnemonic(mnemonic: string): boolean {
  return scureValidateMnemonic(mnemonic, wordlist);
}

export function entropyToMnemonic(entropy: Uint8Array): string {
  return scureEntropyToMnemonic(entropy, wordlist);
}

export function deriveKey(
  seed: Uint8Array,
  path: string,
  versions = MAINNET_VERSIONS,
): {
  privateKey: PrivateKey;
  address: Address;
  publicKey: HexString;
  chainCode: HexString;
  path: string;
  index: number;
} {
  if (!path.startsWith('m/')) throw new InvalidDerivationPathError('Path must start with m/');
  const master = HDKey.fromMasterSeed(seed, versions);
  const child = master.derive(path);
  if (!child.privateKey)
    throw new InvalidDerivationPathError('Cannot derive private key from xpub-only path');
  if (!child.publicKey) throw new InvalidDerivationPathError('Derived key missing public key');
  if (!child.chainCode) throw new InvalidDerivationPathError('Derived key missing chain code');

  const pk = new PrivateKey(Buffer.from(child.privateKey).toString('hex'));

  return {
    privateKey: pk,
    address: privateKeyToAddress(pk),
    publicKey: `0x${Buffer.from(child.publicKey).toString('hex')}` as HexString,
    chainCode: `0x${Buffer.from(child.chainCode).toString('hex')}` as HexString,
    path,
    index: child.index,
  };
}

export function encryptKeystore(_privateKey: PrivateKey, _password: string): never {
  throw new Error(
    'encryptKeystore not implemented — Phase 20 (HDWL-06) will add AES-256-GCM + scrypt',
  );
}

export function decryptKeystore(_blob: unknown, _password: string): never {
  throw new Error(
    'decryptKeystore not implemented — Phase 20 (HDWL-06) will add AES-256-GCM + scrypt',
  );
}

export function exportXpub(seed: Uint8Array, account = 0): string {
  const master = HDKey.fromMasterSeed(seed, MAINNET_VERSIONS);
  const accountKey = master.derive(`m/44'/60'/${account}'`);
  return accountKey.publicExtendedKey;
}

export function fromXpub(xpub: string): HDKey {
  const watchKey = HDKey.fromExtendedKey(xpub);
  // Structural assertion: xpub-derived keys must not hold a private key
  if (watchKey.privateKey !== null) {
    throw new InvalidDerivationPathError('xpub input contained private key material');
  }
  return watchKey;
}

export function deriveAddressFromXpub(xpub: string, index: number): Address {
  const watchKey = fromXpub(xpub); // guard (xpub must not hold a private key) is in fromXpub
  // Path is relative to the xpub's depth (account level = m/44'/60'/0')
  // Absolute: m/44'/60'/0'/0/${index} — expressed as relative: m/0/${index}
  const child = watchKey.derive(`m/0/${index}`);
  if (!child.publicKey)
    throw new InvalidDerivationPathError('Could not derive public key from xpub');
  return publicKeyToAddress(child.publicKey);
}
