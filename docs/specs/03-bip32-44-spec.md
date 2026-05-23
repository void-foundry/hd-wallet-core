# BIP-32/44 Spec — hd-wallet-core

**Artifact:** HDWL-03
**Phase:** 3 — hd-wallet-core
**Plan:** 03-01

---

## Overview

BIP-32 (Bitcoin Improvement Proposal 32) defines **hierarchical deterministic (HD) wallets**: from a single 64-byte master seed, derive a tree of private keys, public keys, and chain codes. Every node in the tree is reproducible from the seed; the tree is identical across every BIP-32-compliant wallet given the same seed.

BIP-44 (Bitcoin Improvement Proposal 44) layers a path convention on top of BIP-32: `m / purpose' / coin_type' / account' / change / address_index`. For Ethereum, this resolves to `m/44'/60'/0'/0/n` — the path that MetaMask, Phantom, Trust Wallet, Ledger, and Trezor all use for the first Ethereum account's nth receiving address. Following BIP-44 is what makes "import the same mnemonic into another wallet and see the same addresses" work.

`hd-wallet-core` implements BIP-32 by delegating to `@scure/bip32.HDKey` (the audited TypeScript implementation by Paul Miller — see ADR-003). This spec is the normative contract for the derivation algorithm, the hardened-vs-normal distinction, the BIP-44 Ethereum path, and the `--index` CLI shorthand — independent of the underlying library version.

---

## BIP-32: HMAC-SHA512 Derivation Algorithm

### Master Key Generation

The master key is generated from the 64-byte seed output of `mnemonicToSeedSync` (HDWL-02 Step 4). The algorithm computes `HMAC-SHA512(key="Bitcoin seed", data=seed)`. The result is split: left 32 bytes become the master private key; right 32 bytes become the master chain code.

```typescript
import { HDKey } from '@scure/bip32';

const MAINNET_VERSIONS = { private: 0x0488ADE4, public: 0x0488B21E };
const masterKey = HDKey.fromMasterSeed(seed, MAINNET_VERSIONS);
// masterKey.privateKey: Uint8Array(32)
// masterKey.publicKey:  Uint8Array(33) — compressed secp256k1
// masterKey.chainCode:  Uint8Array(32) — SENSITIVE
// masterKey.depth:      0
// masterKey.index:      0
```

> **NORMATIVE:** The `versions` parameter is **REQUIRED** in `@scure/bip32` v2 — there is no default value. `hd-wallet-core` MUST always pass an explicit versions object. Mainnet bytes:
>
> ```typescript
> const MAINNET_VERSIONS = { private: 0x0488ADE4, public: 0x0488B21E };
> ```
>
> Testnet bytes (for Sepolia / Goerli — used in test fixtures and example scripts):
>
> ```typescript
> const TESTNET_VERSIONS = { private: 0x04358394, public: 0x043587CF };
> ```
>
> Calling `HDKey.fromMasterSeed(seed)` with no versions argument in v2 throws `TypeError: Cannot read properties of undefined (reading 'private')`. This is a known v2 breaking change from v1 (which defaulted to mainnet). All `hd-wallet-core` call sites MUST pass the versions object explicitly.

The version bytes only affect Base58Check serialization (xpub / xprv prefixes — see HDWL-05). The underlying key material is identical regardless of versions. Using testnet versions in a fixture does NOT change the derived Ethereum addresses, because Ethereum addresses are derived from the raw secp256k1 public key, not from the xpub serialization.

### Child Key Derivation — Normal (Non-Hardened)

A non-hardened child key is derived from `HMAC-SHA512(key=parentChainCode, data=parentPublicKey || childIndex)` where `childIndex < 2^31`. The left 32 bytes are added (mod n, the secp256k1 curve order) to the parent private key to produce the child private key; the right 32 bytes become the child chain code.

**Critical property:** A non-hardened child can be derived from the parent's `xpub` (public key + chain code) alone — no private key required. This is what enables watch-only wallets (HDWL-05): an account-level `xpub` can derive every receiving address without ever exposing a private key.

**Security trade-off:** If an attacker obtains a non-hardened child private key AND the parent chain code, they can compute the parent private key (the relationship is invertible because the child = parent + tweak, and the attacker can compute the tweak from the chain code and child index). This is why chain codes are sensitive material.

### Child Key Derivation — Hardened

A hardened child key is derived from `HMAC-SHA512(key=parentChainCode, data=0x00 || parentPrivateKey || childIndex)` where `childIndex >= 2^31`. The hardened offset `0x80000000` (decimal 2,147,483,648, or `2^31`) is added to the logical index; in path notation, a hardened index is suffixed with an apostrophe (`44'`). The same left-32 / right-32 split applies.

**Critical property:** A hardened child REQUIRES the parent private key — it cannot be derived from `xpub` alone. The HMAC input includes the private key, which the public xpub does not expose.

**Security trade-off:** An attacker who obtains a hardened child private key CANNOT recover the parent private key. The HMAC input is private-key-only, so there is no public-side relationship to invert. This is the property that makes the BIP-44 account level a real security boundary.

### Hardened vs Non-Hardened — Comparison Table

| Property | Hardened (e.g., `44'`) | Non-Hardened (e.g., `0`) |
|----------|------------------------|--------------------------|
| Path notation | Apostrophe suffix: `m/44'` | No apostrophe: `m/0` |
| Index range | `2^31` to `2^32 - 1` | `0` to `2^31 - 1` |
| Input to HMAC-SHA512 | `0x00 \|\| privateKey \|\| index` | `publicKey \|\| index` |
| Requires private key for derivation | Yes — cannot derive from `xpub` | No — can derive from `xpub` alone |
| Security property | Child key leak does NOT expose parent private key | Child key + parent chain code CAN expose parent private key |
| BIP-44 usage | `purpose'`, `coin_type'`, `account'` levels | `change`, `address_index` levels |

### Chain Code — Sensitive Material

The chain code is the right 32 bytes of every HMAC-SHA512 derivation step. It is NOT a public value. The xpub Base58Check serialization (HDWL-05) intentionally bundles the chain code with the public key — meaning the xpub itself is sensitive: anyone with the xpub can derive every non-hardened descendant public key (and therefore every receiving address). For Ethereum's privacy model, this means an xpub leaked to a blockchain analytics company exposes the entire address graph of that account.

> **NORMATIVE:** `hd-wallet-core` MUST treat `HDKey.chainCode` as private key material. It MUST NOT appear in CLI stdout, in log lines, or in any JSON serialization unless the user explicitly invoked `hd-wallet export-xpub` (which bundles it intentionally for watch-only consumers). The `PrivateKey` branded type's `[REDACTED]` contract covers the private key; chain codes are wrapped by an internal `ChainCode` type with the same `[REDACTED]` `toString` / `toJSON` behavior.

---

## BIP-44: Derivation Path Convention

### Path Structure

```
m / purpose' / coin_type' / account' / change / address_index
```

| Segment | Hardened? | Meaning |
|---------|-----------|---------|
| `m` | n/a | The master key (root of the tree) |
| `purpose'` | Yes | The BIP that defines the convention. `44'` = BIP-44. |
| `coin_type'` | Yes | The SLIP-44 coin type. `60'` = Ethereum. |
| `account'` | Yes | The account number. `0'` = first account. Wallets typically expose UI for switching account. |
| `change` | No | `0` = external (receiving) addresses; `1` = internal (change) addresses. Ethereum wallets generally use `0` only because the UTXO model that motivated `change` does not apply to Ethereum's account model. |
| `address_index` | No | The receiving address index. Sequential `0, 1, 2, ...` |

### Ethereum Path

```
m/44'/60'/0'/0/n
```

Breakdown:
- `44'` — BIP-44 purpose
- `60'` — SLIP-44 coin type for Ethereum (mainnet)
- `0'` — first account
- `0` — external (receiving) addresses
- `n` — nth receiving address (zero-indexed)

This is the path that every major Ethereum wallet (MetaMask, Phantom, Trust Wallet, Ledger Live, Trezor Suite) uses by default. Importing the same mnemonic into any of these wallets reproduces the same address sequence starting at `m/44'/60'/0'/0/0`.

> **NORMATIVE — Why the first three levels are hardened and the last two are not:**
>
> The hardened/non-hardened split at the BIP-44 path is not stylistic; it is a deliberate security architecture decision.
>
> - **`purpose'`, `coin_type'`, `account'` are hardened.** Hardening at these levels prevents an attacker who learns a child private key (e.g., the private key for address `m/44'/60'/0'/0/5`) from walking the tree upward to discover the master key, the account key, or sibling accounts. Without the hardened boundary, knowledge of any single leaf private key plus the parent chain code would unlock the entire tree. Specifically:
>   - Hardening at `account'` is the cross-account firewall: a leak of account 0's private keys does NOT compromise account 1, account 2, etc.
>   - Hardening at `coin_type'` is the cross-coin firewall: in a multi-chain mnemonic (BTC + ETH from the same 12 words), a leak of an Ethereum private key does NOT compromise Bitcoin addresses derived from the same seed.
>   - Hardening at `purpose'` is the cross-purpose firewall: a future BIP that uses a different `purpose` value remains isolated from BIP-44 leaks.
>
> - **`change` and `address_index` are NOT hardened.** They are derived from the already-hardened `account'` parent, so the security boundary that matters (the account boundary) is already in place. Non-hardened derivation at these levels enables the watch-only wallet pattern: the account-level `xpub` can derive every receiving address (`m/44'/60'/0'/0/0`, `m/44'/60'/0'/0/1`, ...) without ever holding a private key. This is exactly the property that hardware wallet companion apps and accounting tools (including `crypto-tax` in Phase 6) rely on — they hold an `xpub`, derive addresses for monitoring, and never have signing authority. See HDWL-05 for the watch-only spec.
>
> In short: hardened where a leak would cascade upward, non-hardened where downward derivation from a public key is the explicit feature.

### `--index` Shorthand Expansion

The `hd-wallet derive` CLI command supports two argument styles (per D-07):

- **Shorthand:** `--index N` expands to the full BIP-44 path `m/44'/60'/0'/0/N`. This is the common case — "give me the Nth receiving address of the first Ethereum account."
- **With account:** `--account A --index N` expands to `m/44'/60'/A'/0/N`. The `--account` flag bumps the account level only; the change level stays at `0`.
- **Custom path:** `--path "m/44'/60'/0'/0/0"` accepts any BIP-32-compliant path string verbatim, for consumers who need non-default derivation (e.g., Ledger Live legacy path `m/44'/60'/0'/0` without the trailing index level).

**Why the spec documents this:** The expansion is normative because it determines whether a `hd-wallet derive --index 0` produces the same address as MetaMask's "Account 1 / Address 1". If the expansion drifted (e.g., to `m/44'/60'/N'/0/0`), the CLI would silently produce different addresses for the same shorthand — a portfolio-killing bug. The CLI spec (HDWL-06) references this section as the source of truth for the expansion rule.

`--index N --account A` is the explicit form; `--index N` alone implies `--account 0`. The library equivalent is `deriveKey(seed, { account: A, index: N })` or `deriveKey(seed, { path: 'm/44\'/60\'/0\'/0/0' })`.

---

## HDKey Class Reference

The following fields and methods on `@scure/bip32.HDKey` are the primitives that `hd-wallet-core` consumes. Signatures are verbatim from the package's TypeScript declarations.

```typescript
import { HDKey } from '@scure/bip32';

interface Versions {
  private: number;  // 0x0488ADE4 mainnet, 0x04358394 testnet
  public: number;   // 0x0488B21E mainnet, 0x043587CF testnet
}

class HDKey {
  // Fields
  readonly privateKey: Uint8Array | null;         // null for xpub-derived keys
  readonly publicKey: Uint8Array | null;          // 33-byte compressed secp256k1
  readonly chainCode: Uint8Array | null;          // SENSITIVE — treat as private
  readonly index: number;                         // 0 at root
  readonly depth: number;                         // 0 at root, +1 per derivation step
  readonly parentFingerprint: number;             // first 4 bytes of hash160(parent pubkey)

  // Construct from a 64-byte seed (output of mnemonicToSeedSync).
  static fromMasterSeed(seed: Uint8Array, versions: Versions): HDKey;

  // Derive child by full BIP-32 path string. Apostrophe = hardened (index >= 2^31).
  derive(path: string): HDKey;

  // Derive single child by numeric index. Indexes >= 0x80000000 are hardened.
  deriveChild(index: number): HDKey;

  // Sign a 32-byte hash with the private key (used internally by signMessage in crypto-utils).
  sign(hash: Uint8Array): Uint8Array;

  // Verify a signature against the public key.
  verify(hash: Uint8Array, signature: Uint8Array): boolean;

  // Zero out private key bytes in memory after use. Best-effort security cleanup.
  wipePrivateData(): HDKey;
}

const HARDENED_OFFSET = 0x80000000; // 2^31 — the hardened boundary
```

`hd-wallet-core`'s `deriveKey` function wraps `HDKey.fromMasterSeed(seed, MAINNET_VERSIONS).derive(path)` and converts the result into `{ index, path, privateKey: PrivateKey, address: Address, publicKey: HexString }` — re-using the branded types from `@thyfus-labs/crypto-utils` so the returned `privateKey` carries the `[REDACTED]` serialization contract.

---

## BIP-32 Test Vector 1

This vector is copied verbatim from the BIP-32 specification at <https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki>. It is the canonical "implementations must match this" test for BIP-32 master key generation and serialization.

**Seed (hex):** `000102030405060708090a0b0c0d0e0f`

**Chain m (master key):**
- xprv: `xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi`
- xpub: `xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8`

**Chain m/0H (first hardened child):**
- xprv: `xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7`

The full vitest skeleton consuming this vector is in HDWL-07 (plan 03-03, `specs/07-tdd-spec.md`). The TDD spec extends this vector with a MetaMask cross-check vector (per D-17/D-18) — a portfolio-unique fresh mnemonic whose `m/44'/60'/0'/0/0` Ethereum address is derived independently via `@metamask/eth-hd-keyring` and embedded as the ground-truth value for the full `mnemonic → seed → BIP-32 → Ethereum address` round-trip test.

---

## Common Pitfalls

1. **Missing `versions` parameter — `HDKey.fromMasterSeed` throws on v2**
   - **Symptom:** `TypeError: Cannot read properties of undefined (reading 'private')` thrown from inside `@scure/bip32` when `HDKey.fromMasterSeed(seed)` is called with no second argument. This is a v2 breaking change from v1, which defaulted to mainnet versions. Code that worked under `@scure/bip32@1.x` fails silently on upgrade if linters did not flag the missing argument.
   - **Fix:** Always pass an explicit versions object: `HDKey.fromMasterSeed(seed, { private: 0x0488ADE4, public: 0x0488B21E })`. `hd-wallet-core` defines `MAINNET_VERSIONS` and `TESTNET_VERSIONS` constants at the module boundary and uses them at every call site. Library consumers never construct an `HDKey` directly — they call `deriveKey(seed, ...)` which hard-binds the mainnet versions.

2. **Hardened path requested from xpub — `derive("m/44'/60'/0'")` on an account-level xpub**
   - **Symptom:** `Error: Could not derive hardened child key` (or a similar message from `@scure/bip32`) when `HDKey` was constructed from an xpub (no private key) and then `.derive("...44'/...")` is called. The error is correct but the failure mode is often surprising: a watch-only wallet developer expects to be able to derive any path from any starting node.
   - **Fix:** Hardened derivation requires the parent private key by construction (see the Hardened Derivation section above). An xpub can only derive non-hardened children. For a watch-only wallet (HDWL-05), the convention is to import the xpub at the account level (`m/44'/60'/0'`) and then derive only the non-hardened `change` and `address_index` levels: `xpub.derive("m/0/0")`. Document this in HDWL-05 and in the HDWL-09 consumer docs "Building a Watch-Only Wallet" guide.

3. **Chain code logged as if it were public — xpub leak via debug log**
   - **Symptom:** A developer adds `console.log({ pubkey, chainCode })` while debugging derivation, ships the code, and later realizes the log line gave away the full xpub-derivability of the entire account subtree to whoever has log access.
   - **Fix:** Treat the chain code as private key material — see the NORMATIVE callout in the Chain Code section. `hd-wallet-core` wraps `HDKey.chainCode` in a branded type whose `toString` / `toJSON` returns `"[REDACTED]"`. The only sanctioned way to export a chain code is via `exportXpub` (HDWL-05), which bundles it with the public key into a Base58Check string — an explicit, user-invoked export step.

4. **`--index` interpreted as account — derives the wrong address**
   - **Symptom:** A consumer expects `hd-wallet derive --index 5` to produce the same address as MetaMask's "Account 1 / Address 6" (zero-indexed), but receives a different address. The expansion has drifted from `m/44'/60'/0'/0/5` to `m/44'/60'/5'/0/0` (or some other shape) in a refactor.
   - **Fix:** The `--index` shorthand is normatively defined in this spec (Section "`--index` Shorthand Expansion"). It expands to `m/44'/60'/<account>'/0/<index>` where `<account>` defaults to `0` unless `--account A` is also passed. The CLI spec (HDWL-06) cites this section as the contract. The TDD spec (HDWL-07) includes a regression test that asserts `hd-wallet derive --index 0` produces the same address as the MetaMask cross-check vector at `m/44'/60'/0'/0/0`.

5. **`derive(path)` mutating instead of returning new — chained derivation overwrites parent**
   - **Symptom:** A developer writes `const account = master; const addr = account.derive("0/0");` and then later calls `account.derive("0/1")` expecting to get the second receiving address. Some HDKey implementations mutate `this`; `@scure/bip32` does not, but the assumption is common from other libraries (e.g., older `hdkey`).
   - **Fix:** `@scure/bip32.HDKey.derive` returns a new `HDKey` instance — `this` is unchanged. Document this in the HDKey Class Reference section and in HDWL-09 consumer docs. The `deriveKey` library wrapper takes `(seed, options)` and constructs a fresh master each call, sidestepping the mutation question entirely; consumers who want to keep a master in memory and derive many children should hold the `HDKey` instance from `HDKey.fromMasterSeed` and call `.derive(path)` directly, knowing each call returns a new instance.

6. **`wipePrivateData` not called — private key bytes linger in memory**
   - **Symptom:** A long-running CLI process (e.g., a future signing daemon) derives many private keys but never wipes them. A memory dump or core file leaks all keys derived during the process's lifetime.
   - **Fix:** `HDKey.wipePrivateData()` zeroes out the private key bytes. `hd-wallet-core` library functions that return `PrivateKey` to a caller cannot wipe (the caller still owns the reference), but the CLI MUST call `wipePrivateData` on internal `HDKey` instances after producing the stdout JSON. This is best-effort — V8 may have already copied the bytes elsewhere — but it reduces the window. Document in HDWL-04 (Keystore) and HDWL-06 (CLI) as a defense-in-depth measure.
