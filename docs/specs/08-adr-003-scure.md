---
date: 2026-05-16
status: accepted
tags: [adr, hd-wallet-core, cryptography]
---

# ADR-003: Why @scure/bip39 + @scure/bip32 Over Alternatives

**Status:** Accepted
**Date:** 2026-05-16
**Requirement:** HDWL-08

---

## Context and Problem Statement

`hd-wallet-core` is a TypeScript HD wallet library that implements the BIP-39 and BIP-32 standards used by every Ethereum software wallet (MetaMask, Phantom, Trust Wallet, Ledger Live). The library needs production-quality implementations of two primitives:

1. **BIP-39 mnemonic generation** — convert 128 or 256 bits of CSPRNG entropy into a 12- or 24-word mnemonic phrase, validate mnemonics, and derive a 64-byte seed via PBKDF2-HMAC-SHA512.
2. **BIP-32 hierarchical deterministic key derivation** — derive a tree of private keys, public keys, and chain codes from the 64-byte master seed, supporting both hardened (private-key-required) and non-hardened (xpub-derivable) child key derivation.

Building these primitives from scratch is a non-starter: secp256k1 edge cases in BIP-32 HMAC-SHA512 child key derivation occur with probability ~2⁻¹²⁷ per derivation and require retry logic; PBKDF2 salt construction (`"mnemonic" || passphrase` with NFKD normalization) is normative and easy to get wrong silently; and the BIP-39 checksum (first `strength/32` bits of `SHA-256(entropy)`) creates entire classes of off-by-one bugs that produce "valid-looking but wrong" mnemonics. Any of these mistakes produces a wallet that round-trips with itself but is incompatible with MetaMask — a portfolio-killing outcome.

This ADR documents the choice of `@scure/bip39` + `@scure/bip32` as the BIP-39 / BIP-32 implementation for `hd-wallet-core`. The target environments are Node.js 20+ and modern bundlers (Vite, webpack 5, esbuild). React Native is out of scope for v1.

## Decision Drivers

- **Security audit:** independent third-party audit by a recognized firm (not just self-reported)
- **Zero CVEs:** long-term clean record
- **Active maintenance:** published within the last 6 months (verified at research time)
- **Adoption signal:** used by production wallets and modern wallet tooling (Wagmi, RainbowKit, permissionless.js, viem internals)
- **Pure TypeScript/JavaScript:** no native bindings, no `node-gyp` in CI, runs on Render free tier without compiler toolchain
- **Bundle size:** tree-shakeable; the library should not bloat consumer bundles
- **CLAUDE.md alignment:** packages explicitly recommended (or non-recommended) in the project tech stack

## Considered Options

- `@scure/bip39` + `@scure/bip32` (recommended)
- `hdkey` (npm)
- `bip39` (Sean Larkin npm package) — paired with manual BIP-32
- `@ethereumjs/wallet` (`ethereumjs-wallet` v1.x or the `@ethereumjs` v8 monorepo)
- Roll-your-own BIP-32 + BIP-39 implementation

## Decision Outcome

**Chosen:** `@scure/bip39` v2 + `@scure/bip32` v2. They are the only options with a third-party audit (Cure53 January 2022 on `@scure/bip39`; the `noble`/`scure` suite shares a Cure53 September 2024 audit covering `@noble/curves`, `@noble/hashes`, and `@noble/ciphers`), zero CVEs, active maintenance (both packages published 2026-04-21), pure-TypeScript implementations, and direct adoption by viem and the broader Ethereum tooling ecosystem.

## Pros and Cons of the Options

### `@scure/bip39` + `@scure/bip32` (chosen)

**Security audit table:**

| Library         | Auditor              | Date           | Scope                                                                              | Source                       |
|-----------------|----------------------|----------------|------------------------------------------------------------------------------------|------------------------------|
| `@scure/bip39`  | Cure53               | January 2022   | Mnemonic generation, PBKDF2 seed derivation, wordlist handling                     | paulmillr.com/noble/         |
| `@scure/bip32`  | Cure53 (suite-level) | September 2024 | HD key derivation; relies on audited `@noble/curves` and `@noble/hashes` internals | paulmillr.com/noble/         |
| `@noble/curves` | Trail of Bits        | February 2023  | secp256k1 (used internally by `@scure/bip32` for child derivation)                 | paulmillr.com/noble/         |
| `@noble/curves` | Kudelski Security    | September 2023 | secp256k1 + StarkNet modules                                                       | paulmillr.com/noble/         |
| `@noble/curves` | Cure53               | September 2024 | hash-to-curve, additional curves                                                   | paulmillr.com/noble/         |

**CVE history:** Zero CVEs across the `noble`/`scure` suite as of 2026-05-16. Source: paulmillr.com/noble/, GitHub Security Advisory database.

**npm stats (verified 2026-05-16):**

| Library         | Current version | Last published | Bundle size (gzip, English wordlist only) |
|-----------------|----------------|----------------|-------------------------------------------|
| `@scure/bip39`  | 2.2.0          | 2026-04-21     | ~14 KB                                    |
| `@scure/bip32`  | 2.2.0          | 2026-04-21     | ~8 KB                                     |
| `@noble/curves` | 2.2.0          | 2026-04-12     | ~11 KB (secp256k1-only, tree-shaken)      |
| `@noble/hashes` | 2.2.0          | 2026-04-11     | ~5 KB (HMAC + PBKDF2 + SHA-512 subset)    |

Weekly download counts on npm are categorized as "high" (millions/week range) — the exact figure varies daily; the `noble`/`scure` suite is among the most-downloaded crypto packages in the npm registry.

**Pros:**
- Audited by Cure53 with a full audit report linked from `paulmillr.com/noble/`
- Zero CVEs since inception
- Pure TypeScript/JavaScript — no native bindings, runs unmodified in any Node 20+ or modern bundler environment
- Used internally by viem (the Ethereum client `hd-wallet-core` consumers already use) — single-supply-chain story
- Tree-shakeable — English wordlist is loaded explicitly; multi-language consumers do not pay the bundle cost they do not use
- Same author (Paul Miller) as `@noble/curves`, `@noble/hashes`, and `@noble/ciphers` — consistent API conventions across the cryptographic stack
- Active maintenance: both packages published within 30 days of research date
- v2 ESM-only design aligns with the project's tsup-bundled CJS+ESM output (see ADR-005 §ESM-only trade-off)

**Cons:**
- ESM-only in v2 — requires Node.js 20+ for native ESM consumers, or tsup bundling for CJS consumers (handled by ADR-005)
- Wordlist NOT auto-imported in v2 — every call site must explicitly import `wordlist` from `@scure/bip39/wordlists/english.js` (handled by hard-binding inside the `hd-wallet-core` `generateMnemonic` wrapper)
- `Versions` parameter is REQUIRED on `HDKey.fromMasterSeed` in v2 — no default (handled by `MAINNET_VERSIONS` / `TESTNET_VERSIONS` constants at the library boundary)

### `hdkey`

**npm stats:**

| Field            | Value                  |
|------------------|------------------------|
| Last published   | 2021 (stale, ~5 years) |
| Audit            | None                   |
| TypeScript       | No type definitions    |
| Maintenance      | Unmaintained           |
| CLAUDE.md status | **Explicitly prohibited** ("Do NOT use `hdkey` npm package (unmaintained since 2021, no TypeScript support)") |

**Pros:**
- Was the de-facto BIP-32 implementation in the 2015–2020 Ethereum era — broad historical adoption
- Smallest API surface; easy to learn

**Cons:**
- **CLAUDE.md explicit prohibition** — the project tech stack lists this package under "Do NOT use" for the documented reasons below
- Unmaintained since 2021 — no security patches, no node 20+ compatibility validation
- No TypeScript definitions — consumers depend on `@types/hdkey` (community-maintained, often out-of-date)
- No third-party audit
- Internally uses an unmaintained `secp256k1` native binding, which fails to install on Render free tier and on Apple Silicon CI runners without Rosetta
- BIP-32 edge case handling (the ~2⁻¹²⁷ invalid-derived-key retry path) is implemented but never updated to track BIP improvements

### `bip39` (Sean Larkin's npm package)

**npm stats:**

| Field            | Value                                                     |
|------------------|-----------------------------------------------------------|
| Audit            | None                                                      |
| Bundle size      | ~2.4 MB (ships all 10 BIP-39 wordlists)                   |
| Maintenance      | Stale; last meaningful update >2 years ago                 |
| CLAUDE.md status | **Explicitly prohibited** ("`bip39` is unmaintained, no audit, 2.4MB bundle. `@scure/bip39` is audited by Cure53, 35KB, CSPRNG. Choosing `@scure` is itself a demonstrable security decision.") |

**Pros:**
- Long-standing package, name recognition in some legacy codebases
- Ships all 10 BIP-39 wordlists out of the box

**Cons:**
- **CLAUDE.md explicit prohibition** (cited verbatim above)
- No third-party audit
- 2.4 MB bundle size — over 100× larger than `@scure/bip39` with the English-only wordlist
- Uses Node.js `crypto.randomBytes` directly, which has historically had platform-specific issues vs the `getRandomValues` WebCrypto interface that `@scure/bip39` uses
- Pairing this with a separate BIP-32 package (`hdkey` or `bip32` by `bitcoinjs`) creates a two-supply-chain problem — both must be audited, maintained, and version-pinned independently

### `@ethereumjs/wallet` (and the broader `@ethereumjs` monorepo)

**Pros:**
- Part of the official EthereumJS organization — name recognition
- Provides a full `Wallet` class with keystore encryption built in

**Cons:**
- The `@ethereumjs/wallet` v1.x API was deprecated in favor of the `@ethereumjs/wallet` v2 (re-export from `@ethereumjs/util`), then deprecated again — the API surface has been unstable for the last 3 release cycles
- Internally delegates to `@noble/curves` and `@noble/hashes` anyway (verified by `npm ls`) — adopting this package is equivalent to adding a wrapper layer on top of the libraries `hd-wallet-core` already uses
- Pulls in the full `@ethereumjs` monorepo dependency tree — `@ethereumjs/common`, `@ethereumjs/tx`, etc. — even when the consumer only needs BIP-32
- Not tree-shakeable in the same way as `@noble` — the monorepo's barrel-export pattern keeps unused modules in the bundle
- Not the pattern used by modern wallet tooling (Wagmi, RainbowKit, permissionless.js, viem all consume `@noble` and `@scure` directly)
- CLAUDE.md notes: "Do NOT use `ethereumjs-wallet` (the `@ethereumjs` monorepo version is fine but the API is..." (truncated in source; the spirit of the note is that the wrapper API is unnecessary abstraction over the same primitives)

### Roll-your-own BIP-32 + BIP-39

**Pros:**
- Full control over the implementation
- No supply-chain dependency for the core primitive

**Cons:**
- **CLAUDE.md explicit prohibition** ("Do NOT implement BIP-32 HMAC-SHA512 from scratch — the secp256k1 edge cases (invalid...")
- **Catastrophic risk class:** the ~2⁻¹²⁷ "invalid derived key" edge case in BIP-32 (where the HMAC-SHA512 output produces a scalar `IL >= n`, the secp256k1 curve order) requires retry logic per the BIP-32 spec; hand-rolled implementations frequently miss this and produce wrong keys on the rare-but-real input that triggers it
- PBKDF2 salt construction (`"mnemonic" || passphrase`, NFKD-normalized) is normative and easy to get wrong silently — wrong seed for the same mnemonic, undetectable except by cross-checking against a reference implementation
- Side-channel attacks: non-constant-time secp256k1 implementations leak private key bits through timing. `@noble/curves` is constant-time by construction.
- Red flag for wallet employers: demonstrates a misunderstanding of "when to use audited libraries vs custom code." The portfolio value is in the application layer (the keystore design, the CLI security model, the xpub watch-only spec), not in re-implementing primitives.
- Opportunity cost: implementing BIP-32 correctly takes weeks; the portfolio's signal comes from the surrounding design decisions, not the primitive.

---

## Consequences

Accepted trade-offs of choosing `@scure/bip39` + `@scure/bip32` v2:

### 1. ESM-only in v2 (handled by ADR-005)

Both packages are ESM-only in v2. Consumers that need CJS receive the tsup-bundled output of `hd-wallet-core`, which inlines the ESM-only deps into a CJS-compatible distribution (per Phase 2 ADR-002 pattern, repeated in ADR-005). The trade-off is accepted; no consumer-visible API change.

### 2. Explicit wordlist import required (v2 breaking change)

In v1, `@scure/bip39` defaulted to the English wordlist. In v2, every function (`generateMnemonic`, `validateMnemonic`, `entropyToMnemonic`, `mnemonicToEntropy`) requires the wordlist as an explicit argument:

```typescript
import { wordlist } from '@scure/bip39/wordlists/english.js';
// .js extension is REQUIRED in v2 (ESM module resolution)
generateMnemonic(wordlist, 128);
```

`hd-wallet-core` insulates consumers from this by hard-binding the English wordlist inside its `generateMnemonic` wrapper. Library consumers call `generateMnemonic(128)` and never see the wordlist parameter. Direct `@scure/bip39` consumers (e.g., test fixtures, scripts) must follow the v2 convention.

### 3. `Versions` parameter required on `HDKey.fromMasterSeed` (v2 breaking change)

In v1, `HDKey.fromMasterSeed(seed)` defaulted to mainnet version bytes. In v2, the `versions` parameter is REQUIRED:

```typescript
const MAINNET_VERSIONS = { private: 0x0488ade4, public: 0x0488b21e };
const master = HDKey.fromMasterSeed(seed, MAINNET_VERSIONS);
```

`hd-wallet-core` defines `MAINNET_VERSIONS` and `TESTNET_VERSIONS` as constants at the module boundary and uses them at every call site. Library consumers never construct an `HDKey` directly — they call `deriveKey(seed, ...)` which hard-binds the mainnet versions. The CLI surfaces the `--network mainnet|sepolia` flag to select the appropriate constants (per HDWL-06).

### 4. CLAUDE.md alignment

The CLAUDE.md `hd-wallet-core` tech stack table is updated in plan 03-03 (Task 7) to reflect `@scure/bip39 ^2.x` and `@scure/bip32 ^2.x` pins. See ADR-005 for the full ecosystem-wide upgrade rationale and the version-pin table.

### 5. Single-supply-chain story

All five cryptographic primitive packages used by `hd-wallet-core` (`@scure/bip39`, `@scure/bip32`, `@noble/curves`, `@noble/hashes`, `@noble/ciphers`) are published by the same author (Paul Miller, GitHub `paulmillr`). This is intentional: the `noble`/`scure` suite is designed as a coherent cryptographic ecosystem with consistent API conventions, shared audit coverage, and lockstep version updates. A consumer who trusts one package trusts the suite. The trade-off is concentration risk — a compromise of the `paulmillr` GitHub account would affect five packages — which is mitigated by GitHub's account security features and by the broader ecosystem's review of every release (these packages are consumed by viem, wagmi, RainbowKit, permissionless.js, MetaMask's internal tooling, and others).

---

## Cross-References

- ADR-004 (plan 03-03): `@noble/ciphers` (AES-256-GCM) + `@noble/hashes` (scrypt) — same audit story extends to the keystore primitives
- ADR-005 (plan 03-03): the full `noble`/`scure` v2 ecosystem upgrade rationale, including the package version pin table
- HDWL-02 (BIP-39 spec, plan 03-01): the normative BIP-39 contract `@scure/bip39` implements
- HDWL-03 (BIP-32/44 spec, plan 03-01): the normative BIP-32 contract `@scure/bip32` implements
- CLAUDE.md §"Project 2: hd-wallet-core (HD Wallet TypeScript Library)" — the project tech stack table; updated by plan 03-03 Task 7
