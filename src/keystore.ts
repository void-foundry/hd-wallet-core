import { scrypt } from '@noble/hashes/scrypt.js';
import { gcm } from '@noble/ciphers/aes.js';
import { randomBytes } from '@noble/ciphers/utils.js';
import { PrivateKey } from '@void-foundry/crypto-utils';

// ---------------------------------------------------------------------------
// Error classes — D-09: two-tier OWASP error model with CJS instanceof fix
// ---------------------------------------------------------------------------

export class KeystoreDecryptError extends Error {
  readonly code = 'KEYSTORE_DECRYPT_FAILED' as const;
  constructor() {
    super('Decryption failed');
    this.name = 'KeystoreDecryptError';
    Object.setPrototypeOf(this, KeystoreDecryptError.prototype);
  }
}

export class KeystoreFormatError extends Error {
  readonly code = 'KEYSTORE_FORMAT_INVALID' as const;
  constructor() {
    super('Invalid keystore file');
    this.name = 'KeystoreFormatError';
    Object.setPrototypeOf(this, KeystoreFormatError.prototype);
  }
}

export class KeystoreVersionError extends Error {
  readonly code = 'KEYSTORE_VERSION_UNSUPPORTED' as const;
  constructor() {
    super('Unsupported keystore version');
    this.name = 'KeystoreVersionError';
    Object.setPrototypeOf(this, KeystoreVersionError.prototype);
  }
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export interface KdfParams {
  N: number;
  r: number;
  p: number;
  dkLen: number;
}

/** N=2^17 (131072) — per D-01, supersedes ADR-004 N=2^14 */
export const PRODUCTION_KDF_PARAMS: KdfParams = {
  N: 2 ** 17, // 131072
  r: 8,
  p: 1,
  dkLen: 32,
};

export interface KeystoreJson {
  version: 1;
  kdf: 'scrypt';
  salt: string; // 0x + 64 hex chars (32 bytes)
  iv: string; // 0x + 24 hex chars (12 bytes)
  authTag: string; // 0x + 32 hex chars (16 bytes)
  ciphertext: string; // 0x + variable hex
}

// ---------------------------------------------------------------------------
// Public functions
// ---------------------------------------------------------------------------

/**
 * Encrypt a private key with AES-256-GCM under a scrypt-derived key.
 *
 * IV and salt are generated fresh per call (D-10 — IV freshness is NORMATIVE).
 * Noble/ciphers v2 note: gcm().encrypt() returns `ciphertext || authTag`; the
 * last 16 bytes are the GCM auth tag and MUST be split off before storing.
 */
export function encryptKeystore(
  privateKey: PrivateKey,
  password: string,
  kdfParams: KdfParams = PRODUCTION_KDF_PARAMS,
): KeystoreJson {
  const salt = randomBytes(32); // D-10: fresh salt per call
  const derivedKey = scrypt(password, salt, {
    N: kdfParams.N,
    r: kdfParams.r,
    p: kdfParams.p,
    dkLen: kdfParams.dkLen,
  });
  const iv = randomBytes(12); // D-10: fresh IV per call, generated just before encrypt
  const plaintext = Uint8Array.from(Buffer.from(privateKey.unwrap(), 'hex'));

  // gcm().encrypt() returns ciphertext || authTag concatenated
  const encrypted = gcm(derivedKey, iv).encrypt(plaintext);

  // Split: last 16 bytes are the GCM auth tag
  const ciphertext = encrypted.slice(0, encrypted.length - 16);
  const authTag = encrypted.slice(-16);

  const toHex = (bytes: Uint8Array) => '0x' + Buffer.from(bytes).toString('hex');

  return {
    version: 1,
    kdf: 'scrypt',
    salt: toHex(salt),
    iv: toHex(iv),
    authTag: toHex(authTag),
    ciphertext: toHex(ciphertext),
  };
}

/**
 * Internal: validate keystore blob shape and version.
 * Throws KeystoreFormatError for missing fields, KeystoreVersionError for
 * unsupported version numbers.
 */
function parseKeystore(blob: unknown): KeystoreJson {
  if (
    typeof blob !== 'object' ||
    blob === null ||
    !('version' in blob) ||
    !('kdf' in blob) ||
    !('salt' in blob) ||
    !('iv' in blob) ||
    !('authTag' in blob) ||
    !('ciphertext' in blob)
  ) {
    throw new KeystoreFormatError();
  }

  const b = blob as Record<string, unknown>;

  if (b['version'] !== 1) {
    throw new KeystoreVersionError();
  }

  return blob as KeystoreJson;
}

/**
 * Decrypt a keystore blob and return the wrapped PrivateKey.
 *
 * Wrong password and tampered ciphertext produce the identical error message
 * 'Decryption failed' — no oracle (D-09).
 *
 * The kdfParams parameter must match those used during encryption; the format
 * does not store N/r/p, so caller and decryptor must agree out-of-band.
 */
export function decryptKeystore(
  blob: unknown,
  password: string,
  kdfParams: KdfParams = PRODUCTION_KDF_PARAMS,
): PrivateKey {
  const ks = parseKeystore(blob); // propagates KeystoreFormatError / KeystoreVersionError

  const salt = Buffer.from(ks.salt.slice(2), 'hex');
  const iv = Buffer.from(ks.iv.slice(2), 'hex');
  const authTag = Buffer.from(ks.authTag.slice(2), 'hex');
  const ciphertext = Buffer.from(ks.ciphertext.slice(2), 'hex');

  const derivedKey = scrypt(password, salt, {
    N: kdfParams.N,
    r: kdfParams.r,
    p: kdfParams.p,
    dkLen: kdfParams.dkLen,
  });

  // Reassemble ciphertext || authTag (ciphertext FIRST, tag last)
  const combined = new Uint8Array(ciphertext.length + authTag.length);
  combined.set(ciphertext, 0);
  combined.set(authTag, ciphertext.length);

  let plaintext: Uint8Array;
  try {
    plaintext = gcm(derivedKey, iv).decrypt(combined);
  } catch {
    // Both wrong-password and tampered-ciphertext produce the same message — no oracle
    throw new KeystoreDecryptError();
  }

  return new PrivateKey(Buffer.from(plaintext).toString('hex'));
}
