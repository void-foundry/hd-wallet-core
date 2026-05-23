# xpub Watch-Only Spec — hd-wallet-core

**Artifact:** HDWL-05
**Phase:** 3 — hd-wallet-core
**Plan:** 03-02

---

## Overview

An **extended public key (xpub)** is the public-key counterpart of an extended private key (xprv) in the BIP-32 hierarchical deterministic wallet scheme. It contains everything needed to derive **non-hardened** child public keys — and therefore Ethereum addresses — without ever touching the corresponding private key. This is the foundation of the "watch-only wallet" pattern: a server, dashboard, accounting system, or hardware-wallet companion app can monitor balances and incoming transactions for an entire account tree while the actual signing key remains on the user's signing device (Ledger, Trezor, an air-gapped laptop, an HSM).

In `hd-wallet-core` the xpub is the contract that connects this library to consumers further down the stack:

- **`crypto-tax` (Phase 6)** uses an xpub to enumerate all addresses owned by a user across BIP-44 paths, without requiring the user to upload their private key to a tax dashboard.
- **`tx-indexer` (Phase 4)** can pre-derive the first N addresses for a watched account and subscribe to logs filtered by `address IN (...)` instead of indexing the full chain.
- **`smart-wallet` (Phase 5)** uses the xpub at the account level (`m/44'/60'/0'`) to derive owner addresses for ERC-4337 smart accounts, where the smart account address is deterministic from the owner's EOA address.

This spec defines the on-the-wire format of an xpub, the version-byte encoding that distinguishes mainnet from testnet, the field layout of the 78-byte serialized payload, and — most importantly — the rules around what can and cannot be derived from a public key alone.

---

## xpub Serialization Format

### Field Layout

> **NORMATIVE:** A serialized extended key (xpub or xprv) is a 78-byte big-endian payload with the following fixed layout, followed by a 4-byte SHA-256d checksum, all Base58Check-encoded into the human-readable string:
>
> `version (4 bytes) || depth (1 byte) || parentFingerprint (4 bytes) || index (4 bytes) || chainCode (32 bytes) || key (33 bytes)`
>
> Total payload: **78 bytes** before Base58Check. After Base58Check (which appends a 4-byte SHA-256(SHA-256(payload)) checksum and encodes in Base58), the result is the familiar `xpub6...` or `xprv9...` string of ~111 characters.

| Offset (bytes) | Field               | Size (bytes) | Semantics                                                                                                                                                                                                |
| -------------- | ------------------- | ------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0–3            | `version`           | 4            | Network discriminator. See Version Bytes table below.                                                                                                                                                    |
| 4              | `depth`             | 1            | Depth in the derivation tree. `0x00` = master, `0x01` = first level (e.g., `m/44'`), …, `0x05` = address level (`m/44'/60'/0'/0/0`).                                                                     |
| 5–8            | `parentFingerprint` | 4            | First 4 bytes of `HASH160(parentPublicKey)`. `0x00000000` if depth is 0.                                                                                                                                 |
| 9–12           | `index`             | 4            | Child index. For hardened keys, the high bit is set (`index >= 2^31`). For non-hardened, `index < 2^31`.                                                                                                  |
| 13–44          | `chainCode`         | 32           | The chain code passed into HMAC-SHA512 alongside the key during child derivation. **SENSITIVE** — see Pitfall 3.                                                                                          |
| 45–77          | `key`               | 33           | For xpub: 33-byte compressed secp256k1 public key (`0x02` or `0x03` prefix + 32-byte X coordinate). For xprv: `0x00` + 32-byte private key (the leading zero is the discriminator).                       |

The 33-byte `key` field is the discriminator between xpub and xprv at the byte level: a leading `0x00` byte signals xprv, a leading `0x02` or `0x03` byte signals xpub. The `version` field encodes the same information redundantly — both must agree, and a parser MUST reject any extended key where they disagree.

### Version Bytes (D-15)

| Network | Prefix | Use case             | Version bytes (hex) | Version bytes (decimal) |
| ------- | ------ | -------------------- | ------------------- | ----------------------- |
| Mainnet | `xpub` | Public, shareable    | `0x0488B21E`        | `76067358`              |
| Mainnet | `xprv` | Private, sensitive   | `0x0488ADE4`        | `76066276`              |
| Testnet | `tpub` | Public, shareable    | `0x043587CF`        | `70617039`              |
| Testnet | `tprv` | Private, sensitive   | `0x04358394`        | `70615956`              |

These values are the BIP-32 constants for Bitcoin's mainnet/testnet network namespaces. Ethereum BIP-44 derivation reuses the BIP-32 envelope as-is; the Ethereum chain is distinguished by the BIP-44 coin type (`60'`) inside the derivation path, not by a separate set of version bytes. An xpub for Ethereum mainnet still encodes the `0x0488B21E` Bitcoin-mainnet version bytes — this is intentional and consistent with how MetaMask, Ledger Live, Trezor Suite, and every other Ethereum wallet handles extended keys.

> **NORMATIVE:** The `versions` argument to `HDKey.fromMasterSeed(seed, versions)` MUST be the constant matching the intended network. Mixing mainnet and testnet version bytes produces a structurally valid extended key whose Base58Check string round-trips correctly through any parser — but whose derived addresses target the wrong network. There is no runtime error in `@scure/bip32` for this mismatch: the library trusts the caller. Downstream tools (block explorers, address-format validators, the user's mental model) will silently work with the wrong network until the user notices funds going to addresses that don't appear on the chain they expect.

```typescript
import { HDKey } from '@scure/bip32';

const MAINNET_VERSIONS = { private: 0x0488ADE4, public: 0x0488B21E } as const;
const TESTNET_VERSIONS = { private: 0x04358394, public: 0x043587CF } as const;

// CORRECT — mainnet seed produces mainnet master key, which produces xpub for mainnet
const mainnetMaster = HDKey.fromMasterSeed(seed, MAINNET_VERSIONS);

// WRONG — same seed, but the resulting xpub will encode testnet version bytes,
// confusing any consumer that reads the version-byte prefix to decide which chain to query
const accidentalTestnet = HDKey.fromMasterSeed(seed, TESTNET_VERSIONS);
```

The Sepolia testnet (the active Ethereum testnet for this portfolio per `CLAUDE.md`) uses the BIP-32 testnet version bytes (`tpub`/`tprv`). Code paths in `hd-wallet-core` that target Sepolia for end-to-end testing MUST select `TESTNET_VERSIONS`.

---

## Non-Hardened Child Public Key Derivation from xpub

The defining property of an xpub at depth `d` is that it can derive ALL non-hardened descendants at depth `d+1, d+2, …` **without access to any private key material**. This is the mechanism that enables watch-only wallets, exchange deposit-address generation, and BIP-44 address discovery.

In Ethereum's BIP-44 path `m/44'/60'/0'/0/n`:

| Path segment        | Hardened? | Notes                                                                                            |
| ------------------- | --------- | ------------------------------------------------------------------------------------------------ |
| `m`                 | n/a       | Master key                                                                                       |
| `m/44'`             | yes       | BIP-44 purpose constant                                                                          |
| `m/44'/60'`         | yes       | Ethereum coin type                                                                               |
| `m/44'/60'/0'`      | yes       | Account 0 — **this is the level at which the xpub is exported**                                  |
| `m/44'/60'/0'/0`    | no        | Change chain (`0` = receiving, `1` = change — Ethereum uses `0`)                                  |
| `m/44'/60'/0'/0/n`  | no        | Address index `n` — derived from the account-level xpub without any private key                  |

The account-level xpub (depth = 3) is therefore the **boundary of public derivation**: from it, every receiving address `m/44'/60'/0'/0/0`, `m/44'/60'/0'/0/1`, …, `m/44'/60'/0'/0/n` can be enumerated by a consumer that holds only the xpub. The user's private key never leaves their signing device.

### Why This Works

BIP-32 defines two distinct child derivation algorithms:

- **Hardened derivation** (`index >= 2^31`, denoted in path notation with an apostrophe like `44'`): the HMAC-SHA512 input is `0x00 || privateKey (32 bytes) || index (4 bytes)`. The private key is part of the input, so the parent's private key is REQUIRED. An xpub does not contain the private key and therefore cannot perform this derivation.
- **Non-hardened derivation** (`index < 2^31`, no apostrophe): the HMAC-SHA512 input is `publicKey (33 bytes, compressed) || index (4 bytes)`. The public key is part of the input, and the xpub contains the public key. The first 32 bytes of the HMAC output are interpreted as a scalar `IL` (mod n on secp256k1). The child public key is `parentPublicKey + IL * G` — a public-key-only operation (point addition + scalar multiplication on the curve). The last 32 bytes of the HMAC output become the child's chain code.

The key insight is that scalar-times-generator (`IL * G`) and point addition on secp256k1 are both pure public-key operations. No private key is involved. The same `IL` value, if computed by someone holding the parent private key, would be added to the parent private key (`childPrivateKey = (parentPrivateKey + IL) mod n`) — and the resulting child private key is *exactly* the discrete log of the child public key derived publicly. This symmetry is the magic of BIP-32: the public-derivation and private-derivation trees produce mathematically equivalent keypairs at every non-hardened node.

### Hardened Derivation Limitation

> **NORMATIVE:** Hardened child keys (paths with `'`) CANNOT be derived from an xpub. There is no algorithm, no workaround, no library version that enables this. The hardened-derivation HMAC input contains the parent's private key by design — exactly to prevent the public-derivation-with-leaked-chain-code attack documented in BIP-32 §"Security."
>
> The xpub exported at `m/44'/60'/0'` (depth 3) allows derivation of `m/44'/60'/0'/0/n` and `m/44'/60'/0'/1/n` and any other non-hardened path BELOW depth 3. It does NOT allow derivation of `m/44'/60'/1'/0/0` (account 1), because that requires going up to `m/44'/60'` and re-deriving with hardened index `1'`, which needs the private key at depth 2.
>
> This is the intended access pattern: export one xpub per account, at the account-hardened level. A consumer who wants to watch multiple accounts receives multiple xpubs.

If a downstream consumer needs to enumerate addresses for accounts 0, 1, 2, …, they receive the xpubs for `m/44'/60'/0'`, `m/44'/60'/1'`, `m/44'/60'/2'` separately. This intentional friction prevents accidental "give me all your accounts forever" exposure and keeps the public-derivation surface explicit.

---

## Exporting the Account xpub

The canonical export point is the BIP-44 account level (depth = 3). At this level, the consumer can derive all standard receiving addresses without the ability to walk up to sibling accounts or up to the master key.

```typescript
import { HDKey } from '@scure/bip32';
import { mnemonicToSeedSync } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';

const MAINNET_VERSIONS = { private: 0x0488ADE4, public: 0x0488B21E } as const;

const mnemonic: string = userMnemonic;
const seed: Uint8Array = mnemonicToSeedSync(mnemonic);   // 64 bytes

const master = HDKey.fromMasterSeed(seed, MAINNET_VERSIONS);    // depth = 0
const account = master.derive("m/44'/60'/0'");                  // depth = 3, hardened path

// `publicExtendedKey` getter on HDKey returns the Base58Check-encoded xpub string
const xpub: string = account.publicExtendedKey;
// → 'xpub6E...' (variable length, typically 111 characters)

// `privateExtendedKey` returns the xprv — DO NOT share this
const xprv: string = account.privateExtendedKey;
// → 'xprv9K...' — equivalent to the entire signing capability for account 0
```

Once `xpub` is produced, the application can:

1. Wipe the master and account private data: `master.wipePrivateData(); account.wipePrivateData();`
2. Discard the seed and mnemonic.
3. Hand off the `xpub` string to the watch-only consumer (tx-indexer, crypto-tax, dashboard).

The consumer reconstructs an `HDKey` from the xpub:

```typescript
const watchKey = HDKey.fromExtendedKey(xpub);
// watchKey.privateKey === null
// watchKey.publicKey  !== null
// watchKey.chainCode  !== null  (still sensitive — see Pitfall 3)

// Derive the first 20 receiving addresses without any private key material
for (let i = 0; i < 20; i++) {
  const child = watchKey.derive(`m/0/${i}`);  // path is relative to the xpub's depth
  const address = publicKeyToEthereumAddress(child.publicKey!);
  // index i, address `address`
}
```

Note the relative path `m/0/${i}` — since the xpub was exported at `m/44'/60'/0'`, the consumer treats that as their `m` and derives down from there. The full BIP-44 path being computed is `m/44'/60'/0'/0/${i}`, but the consumer does not — and cannot — express it that way because it does not hold the parent.

---

## Watch-Only Wallet Pattern

The complete watch-only flow:

1. **Owner side (signing device):** Generate the mnemonic on a secure device. Derive the account xpub at `m/44'/60'/0'`. Export `xpub` (text string) to the watcher. Keep the seed and the xprv on the signing device.
2. **Watcher side (server, dashboard):** Reconstruct `HDKey` from the xpub. Derive `m/0/0`, `m/0/1`, …, `m/0/N` and compute Ethereum addresses for each. Subscribe to chain events for those addresses via `tx-indexer`.
3. **Signing flow (rare):** When the owner wants to send a transaction from address `m/0/k`, they (a) compose the unsigned transaction on the watcher side, (b) transfer it to the signing device, (c) the signing device derives `m/44'/60'/0'/0/k` from the seed and signs, (d) the signed transaction goes back to the watcher for broadcast.

Account discovery (the BIP-44 rule that says a wallet stops scanning after 20 consecutive unused addresses — the "gap limit") is a consumer concern, NOT a property of this library. The xpub itself is infinite — it can derive `m/0/0` through `m/0/2^31 - 1`. Knowing when to stop scanning is a policy decision that belongs to the application using the xpub.

> **NOTE (non-normative):** Per Phase 3 decision D-16, the BIP-44 gap-limit account-discovery algorithm is documented in HDWL-09 (consumer docs, plan 03-03) under "Building a Watch-Only Wallet." This spec stays focused on the primitive — the xpub format and what it can derive. The walkthrough of "how to use the xpub to actually find a user's addresses" lives in the consumer docs where it belongs.

---

## xpub vs xprv: When to Use Each

| Question                                                                  | Use xpub | Use xprv |
| ------------------------------------------------------------------------- | -------- | -------- |
| Generating receiving addresses for a user                                 | yes      | no       |
| Watching balances or incoming transactions                                | yes      | no       |
| Building an accounting/P&L report (`crypto-tax`)                          | yes      | no       |
| Indexing chain history filtered by user addresses (`tx-indexer`)          | yes      | no       |
| Signing a transaction                                                     | no       | yes      |
| Signing a message (`hd-wallet sign`)                                      | no       | yes      |
| Recovering the wallet from backup                                         | no       | yes (or mnemonic) |
| Sharing with a third-party service                                        | yes (carefully — see Pitfall 3) | NEVER |

> **NORMATIVE — DO NOT SHARE xprv:** An xprv is functionally equivalent to the seed for the account it represents. Anyone who learns an xprv can derive every private key under that account, sign every transaction, and drain every address. Treat xprv exactly the same as you would treat the mnemonic itself: never transmit it over an unencrypted channel, never display it in a UI without explicit confirmation, never log it, never email it, never paste it into a chat. The CLI specifically forbids `hd-wallet sign --xprv <key>` (see HDWL-06 §`hd-wallet sign`) precisely to prevent this anti-pattern.

The `hd-wallet export-xpub` CLI command (HDWL-06) only outputs the xpub. The xprv is never written to disk or stdout by any CLI command — the only way to get an xprv is to call `account.privateExtendedKey` programmatically, which the library makes available to consumer code but does not surface in the CLI surface.

---

## Common Pitfalls

### 1. Attempting hardened derivation from an xpub

**Symptom:** Calling `xpubHDKey.derive("m/0'/0")` (apostrophe = hardened) throws an error like `Cannot derive hardened key without private key` or returns a key with `privateKey === null` and unexpected `publicKey` bytes (depending on `@scure/bip32` version). The downstream Ethereum address does not match what the signing device produces for the same path.

**Fix:** Only derive non-hardened children from an xpub: paths containing only numeric segments without apostrophes, like `m/0/0`, `m/0/1`, `m/1/0`. If you need addresses under a different hardened account (e.g., `m/44'/60'/1'`), export a separate xpub for that account from the signing device — there is no way to compute it from the existing xpub.

### 2. Mainnet/testnet version-byte mismatch

**Symptom:** `HDKey.fromMasterSeed(seed, MAINNET_VERSIONS)` is called but the application is actually targeting Sepolia, so the resulting xpub starts with `xpub` instead of `tpub`. Downstream consumers that parse the prefix to decide which chain to query end up querying mainnet for addresses that the user is actually using on Sepolia. Balances appear as zero, transactions appear as missing, and the user reports "wallet is broken."

**Fix:** Wire the `versions` argument to the same configuration that determines the RPC endpoint and chain ID. In `hd-wallet-core`, this is the `network: 'mainnet' | 'sepolia'` parameter on the keygen entry point. The mapping is:

```typescript
const NETWORK_VERSIONS = {
  mainnet: { private: 0x0488ADE4, public: 0x0488B21E },
  sepolia: { private: 0x04358394, public: 0x043587CF },  // testnet bytes
} as const;
```

Validate at the boundary that the network parameter matches the consumer's expectation, and never default — require the caller to pass it explicitly.

### 3. Treating the chain code as non-sensitive

**Symptom:** The application logs or transmits the full extended-key payload (or the raw `chainCode` field) over a channel the developer treats as low-risk — analytics, debug logs, error reports. The xpub *and* the chain code together with a single leaked non-hardened CHILD private key allow an attacker to compute the PARENT private key — and from there, every sibling and descendant private key under that parent.

**Fix:** Treat the chain code as exactly as sensitive as the xpub itself. The full xpub string (which contains the chain code in its 78-byte payload) should be shared only with the parties who genuinely need to derive addresses, never with general telemetry or logging systems. If a single child private key is ever compromised (e.g., a hot wallet for an exchange that got phished), immediately rotate the entire account to a new xpub derived from a fresh hardened account index — do not assume the chain code is still safe.

BIP-32 §"Security" is the canonical reference for this attack. It is the reason BIP-44 mandates hardened derivation at the purpose/coin_type/account levels: a leak below the account level cannot propagate above it.

### 4. Confusing xpub with the master public key

**Symptom:** Code exports `master.publicExtendedKey` (the master xpub at depth 0) and shares it with consumers. The consumer can now derive `m/0/0`, `m/0/1`, … — but these are NOT the BIP-44 Ethereum addresses for the user. They are non-standard children of the master, at completely different points in the derivation tree from the addresses the user's signing device produces for the same indices.

**Fix:** Always export the xpub at the BIP-44 account level (`m/44'/60'/0'`, depth 3), never at the master level. The CLI command `hd-wallet export-xpub [--account A]` (HDWL-06) enforces this — there is no `--depth 0` flag, and the only valid output is the account-level xpub. Consumers receive the xpub and derive `m/0/n` (relative to the account), which corresponds to the absolute BIP-44 path `m/44'/60'/A'/0/n`.

---

## Cross-References

- HDWL-03 (BIP-32/44 spec, plan 03-01): full BIP-32 derivation algorithm including hardened vs non-hardened mechanics. This spec assumes the reader has internalized that document.
- HDWL-06 (CLI spec, this plan): `hd-wallet export-xpub` command for producing the xpub from a stored mnemonic.
- HDWL-09 (consumer docs, plan 03-03): "Building a Watch-Only Wallet" — the BIP-44 gap-limit address discovery algorithm and a worked example using this xpub spec.
- HDWL-10 (How It Works, plan 03-03): Mermaid derivation tree showing the boundary between hardened (private-key-required) and non-hardened (xpub-derivable) segments.
- VALT-04 (`bip44-paths.md`, plan 03-04): vault concept article on why `m/44'/60'/0'/0/n` is the path it is, including the security rationale for hardening at the first three levels.
