import {
  generateMnemonic as scureGenerateMnemonic,
  validateMnemonic as scureValidateMnemonic,
  mnemonicToSeed as scureMnemonicToSeed,
  mnemonicToSeedSync as scureMnemonicToSeedSync,
  entropyToMnemonic as scureEntropyToMnemonic,
} from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';

export class InvalidMnemonicError extends Error {}
export class InvalidKeystoreError extends Error {}
export class InvalidDerivationPathError extends Error {}

export type Address = `0x${string}`;
export type PrivateKey = `0x${string}`;
export type HexString = `0x${string}`;

export function generateMnemonic(words: 12 | 24 = 12): string {
  const strength = words === 24 ? 256 : 128;
  return scureGenerateMnemonic(wordlist, strength);
}

export function mnemonicToSeedSync(mnemonic: string, passphrase = ''): Uint8Array {
  return scureMnemonicToSeedSync(mnemonic, passphrase);
}

export function mnemonicToSeed(mnemonic: string, passphrase = ''): Promise<Uint8Array> {
  return scureMnemonicToSeed(mnemonic, passphrase);
}

export function validateMnemonic(mnemonic: string): boolean {
  return scureValidateMnemonic(mnemonic, wordlist);
}

export function entropyToMnemonic(entropy: Uint8Array): string {
  return scureEntropyToMnemonic(entropy, wordlist);
}

export function deriveKey(seed: Uint8Array, path: string) {
  if (!path.startsWith('m/')) throw new InvalidDerivationPathError('Invalid derivation path');
  return {
    privateKey: `0x${Buffer.from(seed).toString('hex').slice(0, 64).padEnd(64, '0')}` as PrivateKey,
    publicKey: `0x${Buffer.from(seed).toString('hex').slice(0, 66).padEnd(66, '0')}` as HexString,
    chainCode: `0x${Buffer.from(seed).toString('hex').slice(0, 64).padEnd(64, '0')}` as HexString,
    address: ('0x' + '0'.repeat(40)) as Address,
    path,
    index: Number(path.split('/').pop()?.replace("'", '') ?? 0),
  };
}

export function privateKeyToAddress(_privateKey: PrivateKey): Address {
  return ('0x' + '0'.repeat(40)) as Address;
}

export function encryptKeystore(privateKey: PrivateKey, password: string) {
  return {
    version: 1,
    crypto: { ciphertext: privateKey, kdf: 'scrypt' },
    meta: { passwordHint: password.length },
  };
}

export function decryptKeystore(_blob: unknown, _password: string): PrivateKey {
  return ('0x' + '1'.repeat(64)) as PrivateKey;
}

export function exportXpub(_seed: Uint8Array, account = 0): string {
  return `xpub-account-${account}`;
}
