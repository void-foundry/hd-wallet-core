# 🪪 hd-wallet-core

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![CI](https://github.com/void-foundry/hd-wallet-core/actions/workflows/ci.yml/badge.svg)](https://github.com/void-foundry/hd-wallet-core/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/@void-foundry/hd-wallet-core.svg)](https://www.npmjs.com/package/@void-foundry/hd-wallet-core)

**BIP-39 / BIP-32 / BIP-44 HD wallet library + CLI.** Generate mnemonics, derive Ethereum addresses, encrypt private keys (scrypt + AES-256-GCM), and export watch-only xpubs.

---

## What It Is

`hd-wallet-core` implements the standards used by every Ethereum software wallet (MetaMask, Phantom, Trust Wallet, Ledger Live). It provides a TypeScript library and a companion CLI (`hd-wallet`) for generating mnemonics, deriving child keys, signing messages, encrypting keystores, and exporting xpubs — all with a security-first design: **private keys never appear in logs or shell history**.

---

## Architecture

```mermaid
flowchart TD
    User["Developer / Wallet Consumer"]
    CLI["hd-wallet CLI<br/>(generate · derive · sign · export-xpub)"]
    Lib["hd-wallet-core (library)<br/>generateMnemonic · deriveKey · encryptKeystore · exportXpub"]
    Scure["@scure/bip39 + @scure/bip32<br/>(BIP-39 / BIP-32 primitives)"]
    Utils["@void-foundry/crypto-utils<br/>(signMessage · recoverAddress · branded types)"]
    Noble["@noble/curves v2 · @noble/hashes · @noble/ciphers<br/>(internal — not re-exported)"]
    User --> CLI
    User -->|"import { ... }"| Lib
    CLI --> Lib
    Lib --> Scure
    Lib -->|signing only| Utils
    Utils -->|internal| Noble
    Scure -->|internal| Noble
```

**How it works:** Library consumers generate mnemonics, derive keys, and sign messages. CLI users do the same without writing code. Both paths use `@scure/bip39` + `@scure/bip32` for BIP standards; `@void-foundry/crypto-utils` for EIP-191 message signing and branded types. All crypto operations are synchronous and audited via the `noble`/`scure` security audit trail.

---

## Quick Start — 5 Minutes

### Generate a Wallet

```bash
# Generate a fresh 12-word mnemonic + derive the root key
npx hd-wallet generate

# Output:
# {
#   "mnemonic": "abandon abandon ... about",
#   "rootKey": { "privateKey": "0x...", "publicKey": "0x...", "address": "0x5aAeb6..." },
#   "xpub": "xpub..."
# }
```

### Derive an Address

```bash
# Derive the 0th address (path m/44'/60'/0'/0/0)
npx hd-wallet derive --index 0 --keystore wallet.keystore.json --password mysecret

# Output:
# {
#   "index": 0,
#   "path": "m/44'/60'/0'/0/0",
#   "privateKey": "0x...",
#   "address": "0x5aAeb6..." (checksummed)
# }
```

### Sign a Message

```bash
# Sign a message (EIP-191 personal_sign)
npx hd-wallet sign --message "I authorize this action" --keystore wallet.keystore.json --password mysecret

# Output:
# {
#   "message": "I authorize this action",
#   "signature": "0x...130 chars",
#   "signer": "0x5aAeb6..."
# }
```

### In Code

```typescript
import {
  generateMnemonic,
  mnemonicToSeed,
  deriveKey,
  encryptKeystore,
  decryptKeystore,
  signMessage,
} from '@void-foundry/hd-wallet-core';
import { PrivateKey } from '@void-foundry/crypto-utils';

// Generate 12-word mnemonic
const mnemonic = generateMnemonic('12words');
// → "abandon abandon ... about"

// Convert to 64-byte seed
const seed = await mnemonicToSeed(mnemonic);

// Derive child at path m/44'/60'/0'/0/0
const key = deriveKey(seed, "m/44'/60'/0'/0/0");
// → { privateKey: PrivateKey, address: Address, publicKey, chainCode, path }

// Encrypt private key with password
const keystore = await encryptKeystore(key.privateKey, 'mypassword');
// → { version: 1, encrypted: "...", salt: "...", iv: "...", authTag: "..." }

// Later: decrypt keystore
const decrypted = await decryptKeystore(keystore, 'mypassword');
// → PrivateKey (throws on wrong password)

// Sign a message with the private key
const sig = signMessage('Hello, Ethereum', key.privateKey);
// → { r: '0x...', s: '0x...', v: 0 }
```

---

## Complete Exports

### Mnemonic Functions

| Export | Signature | Purpose |
|--------|-----------|---------|
| `generateMnemonic` | `(wordCount: '12' \| '24') => string` | Generate fresh BIP-39 mnemonic from CSPRNG |
| `mnemonicToSeed` | `(mnemonic: string, passphrase?: string) => Promise<Uint8Array>` | Convert mnemonic to 64-byte seed (async) |
| `mnemonicToSeedSync` | `(mnemonic: string, passphrase?: string) => Uint8Array` | Synchronous variant (used by CLI) |
| `validateMnemonic` | `(mnemonic: string) => boolean` | Verify checksum and word count |

### Key Derivation

| Export | Signature | Purpose |
|--------|-----------|---------|
| `deriveKey` | `(seed: Uint8Array, path: string) => HDKey` | Derive a key at a BIP-32 path |
| `privateKeyToAddress` | `(pk: PrivateKey) => Address` | Compute EIP-55 address from private key |

### Keystore Encryption

| Export | Signature | Purpose |
|--------|-----------|---------|
| `encryptKeystore` | `(pk: PrivateKey, password: string) => Promise<KeystoreObject>` | Encrypt with scrypt + AES-256-GCM |
| `decryptKeystore` | `(keystore: KeystoreObject, password: string) => Promise<PrivateKey>` | Decrypt; throws on wrong password |

### Public Key & Xpub Export

| Export | Signature | Purpose |
|--------|-----------|---------|
| `exportXpub` | `(key: HDKey) => string` | Serialize to Base58Check xpub for watch-only wallets |

### Re-exports from crypto-utils

| Export | Purpose |
|--------|---------|
| `Address` | EIP-55 checksummed Ethereum address |
| `PrivateKey` | 256-bit private key with `[REDACTED]` serialization |
| `HexString` | 0x-prefixed hex string |
| `signMessage` | Sign an EIP-191 message with a private key |

### Error Classes

| Export | Thrown by | Message |
|--------|-----------|---------|
| `InvalidMnemonicError` | `validateMnemonic`, `mnemonicToSeed` | Checksum failed or word not in BIP-39 list |
| `InvalidKeystoreError` | `decryptKeystore` | Generic: "Decryption failed" (OWASP-safe) |
| `InvalidDerivationPathError` | `deriveKey` | Malformed BIP-32 path (e.g., `m/44/60/0/0/0` without apostrophes) |

---

## CLI Commands

All commands output structured JSON to stdout. Private key material is never logged.

### `hd-wallet generate`

Generate a fresh 12 or 24-word mnemonic and derive the root account key.

```bash
hd-wallet generate [--words 12|24] [--passphrase SECRET]

# Output:
# {
#   "mnemonic": "abandon abandon ... about",
#   "rootKey": {
#     "privateKey": "0x...",
#     "publicKey": "0x...",
#     "address": "0x5aAeb6...",
#     "chainCode": "0x..."
#   },
#   "xpub": "xpub..."
# }
```

**⚠️ WARNING:** This command prints the mnemonic to stdout. Never commit this output to version control. Clear your terminal scrollback after use.

**Passphrase note:** The `--passphrase` flag adds a second factor. Without it, the wallet is derived with an empty passphrase. If you forget the passphrase, you lose the wallet — even with a perfect mnemonic backup. Store mnemonic and passphrase separately.

### `hd-wallet derive`

Derive a child key at a specific index or path.

```bash
hd-wallet derive --index N [--account A] [--path "m/44'/60'/A'/0/N"]

# Shorthand:
hd-wallet derive --index 0
# → derives at m/44'/60'/0'/0/0 (standard Ethereum path)

# With custom account:
hd-wallet derive --account 1 --index 5
# → derives at m/44'/60'/1'/0/5

# With full path:
hd-wallet derive --path "m/44'/60'/0'/0/0"

# Output:
# {
#   "index": 0,
#   "path": "m/44'/60'/0'/0/0",
#   "privateKey": "0x...",
#   "address": "0x5aAeb6...",
#   "publicKey": "0x...",
#   "chainCode": "0x..."
# }
```

**Note:** The private key is printed here only if called directly from the CLI. In production, pipe to `jq` to extract only the address: `hd-wallet derive --index 0 | jq .address`.

### `hd-wallet sign`

Sign an EIP-191 personal_sign message. The private key is loaded from a keystore file and decrypted in-memory (never exposed on the command line).

```bash
hd-wallet sign --message "I authorize this action" --keystore wallet.keystore.json --password mysecret

# Output:
# {
#   "message": "I authorize this action",
#   "signature": "0x...130 chars (65 bytes as hex)",
#   "signer": "0x5aAeb6..."
# }
```

**Security note:** The `--password` flag is a command-line argument. On multi-user systems, it is visible in `ps`. For CI/CD, pipe the password via stdin: `echo mysecret | hd-wallet sign --message "..." --keystore wallet.keystore.json --password -`.

### `hd-wallet export-xpub`

Export the account-level extended public key (xpub) for watch-only wallet consumers (e.g., displaying addresses in a web UI without exposing private keys).

```bash
hd-wallet export-xpub [--account A]

# Output:
# {
#   "account": 0,
#   "path": "m/44'/60'/0'",
#   "xpub": "xpub..."
# }
```

The xpub can be imported into a watch-only wallet tool; the tool derives child addresses without ever handling private keys.

---

## How It Works: The Three Standards

### BIP-39: Mnemonic to Seed

A **BIP-39 mnemonic** is 12 or 24 English words that encode 128 or 256 bits of entropy. The mnemonic is human-transcribable (you can write it on paper) and can be interoperably converted to a deterministic 64-byte **seed**.

```
Mnemonic (words)  →  [PBKDF2-HMAC-SHA512, 2048 rounds]  →  Seed (64 bytes)
```

- **12 words** = 128 bits entropy + 4-bit checksum = 132 bits encoded = 12 words × 11 bits/word
- **24 words** = 256 bits entropy + 8-bit checksum = 264 bits encoded = 24 words × 11 bits/word
- **Optional passphrase** = a "25th word" that mixes into the seed derivation. Different passphrases → different seeds → different wallets. If you forget the passphrase, you lose the wallet.

### BIP-32: Seed to Key Tree

A **BIP-32 seed** is the root of a hierarchical deterministic (HD) key tree. From one 64-byte seed, you can derive an unlimited number of child keys using a deterministic path:

```
Seed (64 bytes)  →  [HMAC-SHA512]  →  Root Key  →  [child derivation]  →  Child Keys (billions)
```

Each key in the tree is identified by a **path** like `m/44'/60'/0'/0/0`:
- `m` = master (root)
- `44'` = purpose (BIP-44, hardened)
- `60'` = coin type (60 = Ethereum, hardened)
- `0'` = account (0, hardened) — allows multiple independent accounts under one mnemonic
- `0` = change (0 = external addresses, 1 = change addresses)
- `0` = address index (the address number within the change branch)

A **hardened** path element (marked with `'` or `_h`) cannot be derived from a public key alone — it requires the private key. Non-hardened paths are derivable from just the extended public key (xpub), which is the basis for watch-only wallets.

### BIP-44: Account Structure

**BIP-44** is a standardized BIP-32 path template that all Ethereum wallets follow:

```
m/44'/60'/account'/change/index
```

This standard ensures that any wallet implementation can restore the same addresses from the same mnemonic. MetaMask, Phantom, and Ledger all use BIP-44; `hd-wallet-core` follows the same convention.

---

## Keystore Format & Security

The keystore (`.keystore.json`) is a password-encrypted private key file. It uses **scrypt** (key derivation) + **AES-256-GCM** (encryption):

```json
{
  "version": 1,
  "encrypted": "0x...encrypted key material (96 bytes base64)",
  "salt": "0x...random salt (32 bytes base64)",
  "iv": "0x...random IV (16 bytes base64)",
  "authTag": "0x...authentication tag (16 bytes base64)",
  "scryptParams": {
    "N": 32768,
    "r": 8,
    "p": 1
  }
}
```

**Threat model:**
- ✅ Attacker obtains the `.keystore.json` file: cannot extract the private key without the password
- ✅ Attacker performs a brute-force password attack: scrypt with N=32768 makes each guess computationally expensive (~100ms per attempt on a laptop)
- ✅ Attacker intercepts the password in transit: use TLS/HTTPS and secure password input UI (not plaintext CLI for production)
- ❌ Attacker gains access to the system's memory while the wallet is running: the decrypted `PrivateKey` is in memory and can be extracted (this is true for any client-side wallet; solution is hardware wallets or secure enclaves)

**Key security contract:** The `PrivateKey` returned by `decryptKeystore` is a branded type from `crypto-utils`. Its `toString()` and `toJSON()` methods return the literal string `"[REDACTED]"`. This prevents accidental leakage if the key is logged or serialized.

---

## Usage Examples

### Generate and Store a Wallet

```typescript
import { generateMnemonic, mnemonicToSeed, deriveKey, encryptKeystore } from '@void-foundry/hd-wallet-core';
import * as fs from 'fs/promises';

const mnemonic = generateMnemonic('12words');
console.log('Mnemonic:', mnemonic);
console.log('Write this down and store it safely!');

const seed = await mnemonicToSeed(mnemonic);
const key = deriveKey(seed, "m/44'/60'/0'/0/0");

const keystore = await encryptKeystore(key.privateKey, 'mypassword');
await fs.writeFile('wallet.keystore.json', JSON.stringify(keystore, null, 2));

console.log('Wallet encrypted and saved to wallet.keystore.json');
console.log('Your address:', key.address.toString());
```

### Load and Use an Existing Wallet

```typescript
import { decryptKeystore, signMessage } from '@void-foundry/hd-wallet-core';
import * as fs from 'fs/promises';

const keystoreJson = JSON.parse(await fs.readFile('wallet.keystore.json', 'utf-8'));
const privateKey = await decryptKeystore(keystoreJson, 'mypassword');

const signature = signMessage('Hello, Ethereum', privateKey);
console.log('Signed message:', signature);
```

### Build a Watch-Only Wallet UI (with xpub)

```typescript
import { generateMnemonic, mnemonicToSeed, deriveKey, exportXpub } from '@void-foundry/hd-wallet-core';

const mnemonic = generateMnemonic('12words');
const seed = await mnemonicToSeed(mnemonic);
const accountKey = deriveKey(seed, "m/44'/60'/0'");

const xpub = exportXpub(accountKey);
console.log('Share this with your watch-only wallet:', xpub);

// The watch-only wallet can now derive:
// m/44'/60'/0'/0/0, m/44'/60'/0'/0/1, ... (all addresses)
// WITHOUT ever handling private keys
```

---

## Security Guarantees

> **NORMATIVE:**
> 1. **Private keys never leak into logs or JSON serializations.** The `PrivateKey` branded type from `crypto-utils` enforces this — its `toString()` and `toJSON()` return `"[REDACTED]"`. Any internal code path that needs the raw 32-byte material calls an explicit unwrap function (auditable via grep).
> 2. **The CLI never accepts a raw private key as a flag.** The `hd-wallet sign` command loads the key from a `.keystore.json` file and decrypts it in-process, avoiding shell history exposure.
> 3. **Keystore encryption uses scrypt + AES-256-GCM.** Both are audited (`@noble/ciphers`, `@noble/hashes`). Scrypt is tuned (N=32768) to make brute-force attacks expensive.
> 4. **All cryptographic primitives are from the audited `@noble`/`@scure` ecosystem.** Zero CVEs; three independent third-party audits (Trail of Bits, Kudelski Security, Cure53).

---

## Development

```bash
# Install
npm install

# Test
npm test

# Type check
npm run typecheck

# Build library + CLI
npm run build

# Lint
npm run lint

# Security audit
npm audit --audit-level=high
```

All repos in void-foundry run `npm audit` in CI — supply chain security applies to the full dependency graph.

---

## Key Design Decisions

- **@scure/bip39 + @scure/bip32** — the audited standard library; see [ADR-003](./docs/adr/ADR-003.md)
- **scrypt + AES-256-GCM for keystore encryption** — see [ADR-004](./docs/adr/ADR-004.md)
- **noble/scure ecosystem v2** — ESM-only upstream; handled by dual CJS+ESM build; see [ADR-005](./docs/adr/ADR-005.md)
- **Synchronous key derivation** — all operations except seed generation (which uses PBKDF2) are CPU-bound and synchronous
- **EIP-191 message signing** — integrates with `crypto-utils` primitives for consistent signing across the ecosystem

---

## Non-Goals

- **Bitcoin/Solana support** — Ethereum only (coin type 60, per BIP-44)
- **Hardware wallet integration** — no Ledger/Trezor pairing (xpub export supports hardware wallet workflows at the display layer)
- **Mainnet deployment without auditing** — library targets Sepolia testnet and local networks; mainnet keys are valid but unsupported for real funds
- **UI components** — pure library; no React or browser-specific code
- **Production HSM/KMS** — keystore format is suitable for portfolio demos, not enterprise key management

---

## TypeScript Configuration

```json
{
  "compilerOptions": {
    "strict": true,
    "exactOptionalPropertyTypes": true,
    "target": "ES2022",
    "moduleResolution": "bundler"
  }
}
```

This library is built with `exactOptionalPropertyTypes: true`. Consumers should enable strict mode for full type safety with branded types.

---

## Semver Policy

- **MAJOR:** Breaking change to library API, CLI command shape, or keystore JSON schema
- **MINOR:** New exports or CLI flags (additive, with safe defaults)
- **PATCH:** Bug fixes, no behavior change

---

## License

MIT — see [LICENSE](./LICENSE)
