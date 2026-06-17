import { readFileSync } from 'node:fs';
import { HDKey } from '@scure/bip32';
import {
  generateMnemonic,
  validateMnemonic,
  mnemonicToSeedSync,
  deriveKey,
  exportXpub,
  decryptKeystore,
  MAINNET_VERSIONS,
  TESTNET_VERSIONS,
  privateKeyToAddress,
} from './index.js';
import type { KdfParams } from './index.js';
import type { PrivateKey } from './index.js';
import { signMessage } from '@void-foundry/crypto-utils';

// ---------------------------------------------------------------------------
// Types for handler options
// ---------------------------------------------------------------------------

export interface ResolveKeyOpts {
  keystore?: string;
  mnemonic?: string;
  password?: string;
  stdinPassphrase?: boolean;
  kdfParams?: KdfParams;
  /** Injected in tests to replace the /dev/stdin read. Defaults to the real stdin reader. */
  readStdin?: () => string;
}

type ResolveKeyResult =
  | { fromMnemonic: false; privateKey: PrivateKey }
  | { fromMnemonic: true; seed: Uint8Array };

// ---------------------------------------------------------------------------
// Internal helper: resolvePrivateKey
// ---------------------------------------------------------------------------

function resolvePassphrase(opts: ResolveKeyOpts): string {
  if (opts.stdinPassphrase) {
    return opts.readStdin ? opts.readStdin() : readFileSync('/dev/stdin', 'utf-8').trim();
  }
  return opts.password ?? '';
}

function resolveKeyFromKeystore(opts: ResolveKeyOpts): PrivateKey {
  const keystorePath = opts.keystore!;
  const blob = JSON.parse(readFileSync(keystorePath, 'utf-8')) as unknown;
  const passphrase = resolvePassphrase(opts);
  return decryptKeystore(blob, passphrase, opts.kdfParams);
}

function resolveKey(opts: ResolveKeyOpts): ResolveKeyResult {
  if (opts.keystore !== undefined) {
    const privateKey = resolveKeyFromKeystore(opts);
    return { fromMnemonic: false, privateKey };
  }
  if (opts.mnemonic !== undefined) {
    if (!validateMnemonic(opts.mnemonic)) {
      throw new Error('Invalid mnemonic');
    }
    const passphrase = resolvePassphrase(opts);
    const seed = mnemonicToSeedSync(opts.mnemonic, passphrase);
    return { fromMnemonic: true, seed };
  }
  throw new Error('Must provide --keystore or --mnemonic');
}

// Emit D-04 mnemonic warning to stderr when --mnemonic flag is used
function emitMnemonicWarning(): void {
  process.stderr.write(
    JSON.stringify({
      warning:
        'Passing mnemonic via --mnemonic flag exposes it in shell history and process lists. Use --keystore for production use.',
    }) + '\n',
  );
}

// ---------------------------------------------------------------------------
// Handler: runGenerate
// ---------------------------------------------------------------------------

export interface RunGenerateOpts {
  words: 12 | 24;
  network?: 'mainnet' | 'sepolia';
}

export function runGenerate(opts: RunGenerateOpts): {
  mnemonic: string;
  rootKey: string;
  xpub: string;
} {
  const mnemonic = generateMnemonic(opts.words);
  const seed = mnemonicToSeedSync(mnemonic);
  const versions = opts.network === 'sepolia' ? TESTNET_VERSIONS : MAINNET_VERSIONS;
  const master = HDKey.fromMasterSeed(seed, versions);
  const rootKey = master.privateExtendedKey!;
  const xpub = exportXpub(seed, 0);
  return { mnemonic, rootKey, xpub };
}

// ---------------------------------------------------------------------------
// Handler: runDerive
// ---------------------------------------------------------------------------

export interface RunDeriveOpts {
  keystore?: string;
  mnemonic?: string;
  password?: string;
  stdinPassphrase?: boolean;
  readStdin?: () => string;
  index?: number;
  account?: number;
  path?: string;
  network?: string;
  kdfParams?: KdfParams;
}

export function runDerive(opts: RunDeriveOpts): {
  index: number;
  account: number;
  path: string;
  privateKey: '[REDACTED]';
  address: string;
} {
  const index = opts.index ?? 0;
  const account = opts.account ?? 0;
  const versions = opts.network === 'sepolia' ? TESTNET_VERSIONS : MAINNET_VERSIONS;
  const derivationPath = opts.path ?? `m/44'/60'/${account}'/0/${index}`;

  if (opts.mnemonic !== undefined) {
    emitMnemonicWarning();
  }

  const resolved = resolveKey(opts);

  if (!resolved.fromMnemonic) {
    // Keystore path: private key is stored directly (leaf key)
    const address = privateKeyToAddress(resolved.privateKey);
    return {
      index,
      account,
      path: derivationPath,
      privateKey: '[REDACTED]',
      address: address.value,
    };
  } else {
    // Mnemonic path: derive from seed
    const result = deriveKey(resolved.seed, derivationPath, versions);
    return {
      index,
      account,
      path: derivationPath,
      privateKey: '[REDACTED]',
      address: result.address.value,
    };
  }
}

// ---------------------------------------------------------------------------
// Handler: runSign
// ---------------------------------------------------------------------------

export interface RunSignOpts {
  keystore?: string;
  mnemonic?: string;
  password?: string;
  stdinPassphrase?: boolean;
  message: string;
  index?: number;
  account?: number;
  path?: string;
  kdfParams?: KdfParams;
}

export function runSign(opts: RunSignOpts): {
  message: string;
  path: string;
  signer: string;
  signature: { r: string; s: string; v: number };
  compactSignature: string;
} {
  const index = opts.index ?? 0;
  const account = opts.account ?? 0;
  const derivationPath = opts.path ?? `m/44'/60'/${account}'/0/${index}`;

  if (opts.mnemonic !== undefined) {
    emitMnemonicWarning();
  }

  const resolved = resolveKey(opts);

  let privateKey: PrivateKey;
  if (!resolved.fromMnemonic) {
    privateKey = resolved.privateKey;
  } else {
    const result = deriveKey(resolved.seed, derivationPath);
    privateKey = result.privateKey;
  }

  const sig = signMessage(opts.message, privateKey);
  const signer = privateKeyToAddress(privateKey);
  const compactSignature =
    '0x' + sig.r.slice(2) + sig.s.slice(2) + sig.v.toString(16).padStart(2, '0');

  return {
    message: opts.message,
    path: derivationPath,
    signer: signer.value,
    signature: { r: sig.r, s: sig.s, v: sig.v },
    compactSignature,
  };
}

// ---------------------------------------------------------------------------
// Handler: runExportXpub
// ---------------------------------------------------------------------------

export interface RunExportXpubOpts {
  keystore?: string;
  mnemonic?: string;
  password?: string;
  stdinPassphrase?: boolean;
  account?: number;
  network?: string;
  kdfParams?: KdfParams;
}

export function runExportXpub(opts: RunExportXpubOpts): {
  account: number;
  path: string;
  xpub: string;
} {
  const account = opts.account ?? 0;

  if (opts.mnemonic !== undefined) {
    emitMnemonicWarning();
  }

  if (opts.keystore !== undefined) {
    throw new Error(
      'Cannot derive xpub from a leaf keystore — use --mnemonic or a master-seed keystore',
    );
  }

  if (opts.mnemonic === undefined) {
    throw new Error('Must provide --keystore or --mnemonic');
  }

  if (!validateMnemonic(opts.mnemonic)) {
    throw new Error('Invalid mnemonic');
  }

  const passphrase = resolvePassphrase(opts);
  const seed = mnemonicToSeedSync(opts.mnemonic, passphrase);
  const xpub = exportXpub(seed, account);
  const path = `m/44'/60'/${account}'`;

  return { account, path, xpub };
}
