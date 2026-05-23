# PRD — hd-wallet-core

**Artifact:** HDWL-01
**Phase:** 3 — hd-wallet-core
**Plan:** 03-01

---

## What It Is

`hd-wallet-core` is a TypeScript library and companion CLI that implements the BIP-39 / BIP-32 / BIP-44 standards used by every Ethereum software wallet (MetaMask, Phantom, Trust Wallet) to convert a mnemonic phrase into a deterministic tree of private keys, public keys, and Ethereum addresses. It exposes a small library surface for programmatic consumption (`generateMnemonic`, `mnemonicToSeed`, `deriveKey`, `encryptKeystore` / `decryptKeystore`, `exportXpub`) and a CLI (`hd-wallet generate | derive | sign | export-xpub`) whose output is structured JSON to stdout — designed so that a developer building wallet infrastructure can derive a key, sign a message, or export a watch-only xpub in five minutes without reading the BIP specifications cold.

The library is built on the audited `@scure/bip39` + `@scure/bip32` stack from Paul Miller. It does **not** import `@noble/curves` directly (per D-03) — signing operations route through `@thyfus-labs/crypto-utils`, which owns the `signMessage` / `recoverAddress` primitives and the branded `Address` / `PrivateKey` / `HexString` types. The branded `PrivateKey` from crypto-utils carries a `[REDACTED]` serialization contract: it is impossible to accidentally leak a private key into a JSON log line through this library.

---

## Complete Exports Table

> **NORMATIVE:** All public exports listed below. Single entry point per Phase 2 D-06 (`import { ... } from 'hd-wallet-core'`). No subpath imports. CLI-only helpers are not exported from the library entry point.

| Export | Type | Spec | Purpose |
|--------|------|------|---------|
| `generateMnemonic` | function | HDWL-02 | Generate a fresh BIP-39 mnemonic (12 or 24 words). Wraps `@scure/bip39` with the English wordlist pre-bound. |
| `mnemonicToSeed` | function | HDWL-02 | Convert mnemonic + optional passphrase to 64-byte seed via PBKDF2-HMAC-SHA512 (2048 rounds). |
| `validateMnemonic` | function | HDWL-02 | Verify a mnemonic's checksum against the English wordlist. Returns `boolean`. |
| `deriveKey` | function | HDWL-03 | Derive an `HDKey` from a 64-byte seed at a BIP-32 path (e.g., `m/44'/60'/0'/0/0`). Returns `{ privateKey, publicKey, chainCode, address, path, index }`. |
| `privateKeyToAddress` | function | HDWL-03 | Compute the EIP-55 checksummed `Address` for a given `PrivateKey`. Routes through `@thyfus-labs/crypto-utils`. |
| `encryptKeystore` | function | HDWL-04 | Encrypt a `PrivateKey` with a user password using scrypt + AES-256-GCM. Returns the keystore JSON object. |
| `decryptKeystore` | function | HDWL-04 | Decrypt a `.keystore.json` blob with a password. Returns `PrivateKey` on success; throws a user-facing generic error on auth-tag mismatch. |
| `exportXpub` | function | HDWL-05 | Serialize an account-level `HDKey` to Base58Check `xpub` for watch-only consumers. |
| `Address` | re-export | crypto-utils UTILS-02 | EIP-55 checksummed Ethereum address (branded type). |
| `PrivateKey` | re-export | crypto-utils UTILS-02 | Private key with `[REDACTED]` serialization in `toString` / `toJSON`. |
| `HexString` | re-export | crypto-utils UTILS-02 | `0x`-prefixed hex string brand. |
| `InvalidMnemonicError` | error class | HDWL-02 | Thrown by `validateMnemonic`-gated functions on bad checksum or non-wordlist word. |
| `InvalidKeystoreError` | error class | HDWL-04 | Thrown by `decryptKeystore` — user-facing message is generic per the two-tier error model. |
| `InvalidDerivationPathError` | error class | HDWL-03 | Thrown by `deriveKey` on malformed BIP-32 path strings. |

---

## CLI Summary

The CLI is a thin wrapper over the library; every command emits **structured JSON to stdout** (D-05). Full grammar is in HDWL-06 (spec) — this section is the orientation map.

> **WARNING — CLI output is sensitive:** `hd-wallet generate`, `hd-wallet derive`, and `hd-wallet export-xpub` print key material to stdout. Never log this output. Clear the terminal scrollback after use. The CLI is designed for scripted consumption (`hd-wallet generate | jq '.mnemonic'`), not for interactive copy-paste from terminal history.

| Command | Purpose | Output shape |
|---------|---------|--------------|
| `hd-wallet generate [--words 12\|24]` | Generate a fresh mnemonic and root key. **Root-only output** per D-08 (principle of least exposure — derived child keys are not in the output). | `{ "mnemonic": "...", "rootKey": "...", "xpub": "..." }` |
| `hd-wallet derive --index N [--account A] [--path "m/..."]` | Derive a child key. `--index N` is shorthand for `m/44'/60'/0'/0/N` per D-07; `--account A` expands to `m/44'/60'/A'/0/N`; `--path` accepts a full BIP-32 path verbatim. | `{ "index": N, "path": "m/...", "privateKey": "0x...", "address": "0x..." }` |
| `hd-wallet sign --message MSG --keystore PATH --password PWD` | Sign an EIP-191 message. Private key is **never** a CLI flag (D-06) — it is loaded from a `.keystore.json` file and decrypted in-process to avoid shell-history exposure. | `{ "message": "...", "signature": "0x...", "signer": "0x..." }` |
| `hd-wallet export-xpub [--account A]` | Export the account-level `xpub` for watch-only wallet consumers. Defaults to account 0. | `{ "account": A, "path": "m/44'/60'/A'", "xpub": "xpub..." }` |

Full flag grammar, exit codes, error JSON shape, and CLI verification checklist are in HDWL-06.

---

## Security Guarantee

> **NORMATIVE:**
> 1. Private keys MUST never appear in application logs, stack traces, or JSON serializations produced by this library. The `PrivateKey` branded type from `@thyfus-labs/crypto-utils` enforces this contract — its `toString()` and `toJSON()` return the literal string `"[REDACTED]"`. Any internal code path that needs the raw 32-byte material must call the explicit unwrap accessor; the unwrap call site is the only place a leak can occur and is auditable via grep.
> 2. The `hd-wallet sign` CLI command MUST NOT accept a raw private key as a flag (D-06). The keystore + password workflow is the only signing path. Rationale: a flag value is recorded in shell history (`~/.zsh_history`, `~/.bash_history`) and visible in `ps` while the process runs.
> 3. CLI stdout is the only intended output channel. The CLI MUST NOT write key material to a file unless the user passed an explicit `--out` flag (defined per-command in HDWL-06), and MUST NOT log to stderr beyond non-sensitive diagnostic text.
> 4. The `hd-wallet generate` command outputs **root-only** key material (D-08) — `{ mnemonic, rootKey, xpub }`. Derived child keys are NOT included. Callers who need child keys run `hd-wallet derive --index N` as a separate command, which forces explicit per-key terminal exposure rather than batch printing.

The README repeats this guarantee in the Quick Start section (per the FOUND-05 template; see Non-Goals below).

---

## Semver Contract

The following semver policy applies to `hd-wallet-core`:

- **MAJOR:** Any breaking change to the library's exported types or function signatures; any change to the keystore JSON schema (`version` field bump in `.keystore.json`); any change to a CLI command's stdout JSON shape; any change to the default derivation path or default word count.
- **MINOR:** New exports added (no existing exports changed); new CLI flags that are additive and have safe defaults; new error subclasses; new optional fields in the keystore JSON (consumers that ignore unknown fields are unaffected).
- **PATCH:** Bug fixes that do not change behavior for valid inputs. Examples: tightening an error message, fixing an edge case in path parsing, correcting documentation in JSDoc.

**Internal dependency policy:** `@scure/bip39` and `@scure/bip32` are implementation details. A pinned upgrade that does not change `hd-wallet-core`'s public API is not a semver event. `@thyfus-labs/crypto-utils` is a peer dependency; a peer-dep major bump IS a `hd-wallet-core` major bump.

---

## Non-Goals

The following are explicitly out of scope for `hd-wallet-core`:

- **No Solana / Bitcoin / non-EVM key formats.** Ethereum (SLIP-44 coin type 60) only. Solana ed25519 derivation is deferred to HDWL-V2-01.
- **No hardware wallet integration.** No FIDO2, no WebAuthn, no Ledger/Trezor protocol shim. The xpub export (HDWL-05) supports the watch-only side of a hardware wallet workflow, but pairing or signature requests are out of scope.
- **No mainnet deployment with real funds.** The library targets Sepolia testnet and local Hardhat networks. Mainnet keys generated by this library are technically valid but the README carries a prominent warning.
- **No frontend UI.** No React component library, no browser extension, no QR-code rendering of mnemonics. The library is consumable from a browser bundle (dual CJS+ESM via tsup, per D-02) but ships no UI primitives.
- **No production key management service.** No HSM integration, no KMS adapter, no multi-party computation. The keystore (HDWL-04) is a single-user, password-encrypted file format suitable for portfolio-grade demos, not a production secrets backend.
- **No mnemonic recovery from partial input.** If a user has 11 of 12 words, this library cannot suggest the 12th. The BIP-39 checksum makes this technically possible but it is a feature wallet-recovery vendors charge for; out of portfolio scope.
- **No automatic account discovery / gap-limit scanning.** Watch-only wallet consumers that need BIP-44 gap-limit scanning (20 consecutive unused addresses = stop) implement that pattern themselves; the HDWL-09 consumer docs include a worked "Building a Watch-Only Wallet" guide that demonstrates it (per D-16), but the primitive is not exported.

---

## README Architecture Reference

Per D-29, the `hd-wallet-core` README uses the FOUND-05 template (Architecture section with Mermaid diagram, Key Decisions with ADR links only, Development section). The diagram prescribed for the README:

```mermaid
flowchart TD
    User["Developer / Wallet Consumer"]
    CLI["hd-wallet CLI<br/>(generate · derive · sign · export-xpub)"]
    Lib["hd-wallet-core (library)<br/>generateMnemonic · deriveKey · encryptKeystore · exportXpub"]
    Scure["@scure/bip39 + @scure/bip32<br/>(BIP-39 / BIP-32 primitives)"]
    Utils["@thyfus-labs/crypto-utils<br/>(signMessage · recoverAddress · branded types)"]
    Noble["@noble/curves v2 · @noble/hashes · @noble/ciphers<br/>(internal — not re-exported)"]
    User --> CLI
    User -->|"import { ... }"| Lib
    CLI --> Lib
    Lib --> Scure
    Lib -->|signing only| Utils
    Utils -->|internal| Noble
    Scure -->|internal| Noble
```

The diagram shows `@noble/*` as internal to both `@scure/*` and `crypto-utils`. Consumers do NOT import `@noble/*` directly through `hd-wallet-core` — this mirrors Phase 2's D-05 boundary.

---

## Verification Checklist

After implementing the library and CLI, verify:

1. **All 14 exports are present in `src/index.ts`:**

   Expected: `grep -c "^export" src/index.ts` returns at least 14. No wildcard re-exports (`export *` should not appear). All export names match this PRD's Exports Table.

2. **CLI binary is registered:**

   Expected: `package.json` has a `"bin"` field mapping `hd-wallet` to `./dist/cli.js`. `npx hd-wallet --help` after `npm install` prints a usage block listing all four commands: `generate`, `derive`, `sign`, `export-xpub`.

3. **PrivateKey REDACTED contract is enforced:**

   Expected: A test that constructs an `HDKey`-derived `PrivateKey`, calls `JSON.stringify({ pk })`, and asserts the result contains the literal substring `"[REDACTED]"` and does NOT contain any 64-character hex substring. Cross-references the crypto-utils branded type contract (UTILS-02).

4. **`hd-wallet sign` rejects raw-private-key flag:**

   Expected: `hd-wallet sign --private-key 0xabc... --message hi` exits non-zero with a stderr message naming the keystore workflow. The `--private-key` flag does not exist in the CLI grammar (HDWL-06).

5. **`hd-wallet generate` output is root-only:**

   Expected: `hd-wallet generate | jq 'keys'` returns exactly `["mnemonic", "rootKey", "xpub"]`. No `derivedKeys`, no `addresses`, no child key array.

6. **Non-Goals are honored:**

   Expected: `package.json` `dependencies` does NOT include `@solana/*`, `bitcoinjs-lib`, `@ledgerhq/*`, or any UI framework (`react`, `vue`, `svelte`). The library bundle size (measured via `npm pack --dry-run`) is under 100KB for the dist tarball.

7. **Phase success criterion 1:**

   Expected: This PRD (HDWL-01) covers the library API (Exports Table), CLI usage (CLI Summary), and the security guarantee that private keys never appear in logs (Security Guarantee section with NORMATIVE callout). Reviewer confirms all three sections are present and substantive.
