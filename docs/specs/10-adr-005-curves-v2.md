---
date: 2026-05-16
status: accepted
tags: [adr, hd-wallet-core, dependencies, esm]
---

# ADR-005: noble/scure Ecosystem v2 Upgrade

**Status:** Accepted
**Date:** 2026-05-16
**Requirement:** HDWL-08

---

## Context and Problem Statement

CLAUDE.md pins all five `@noble`/`@scure` packages used by `hd-wallet-core` at v1.x:

```
@noble/curves   ^1.8
@noble/hashes   ^1.7
@noble/ciphers  ^1.x
@scure/bip39    ^1.5
@scure/bip32    ^1.6
```

At research time (verified 2026-05-16 against the npm registry — see 03-RESEARCH.md), the entire `noble`/`scure` ecosystem has moved to v2.x simultaneously. All five packages are at v2.2.0, with last-publish dates in April 2026 (within 30 days of research). The Cure53 September 2024 audit covered the v2.x series of `@noble/curves`, `@noble/hashes`, and `@noble/ciphers`; v1.x is no longer the audited or actively-patched series.

The v2 upgrade is not optional in the long term. CLAUDE.md was written when v1 was current; the pins are stale, not principled. This ADR documents the decision to upgrade all five packages in lockstep (rather than partial upgrades or staying on v1), the trade-offs accepted (ESM-only distribution, three breaking API changes), and the CLAUDE.md update task that records the new pins.

The decision interacts with ADR-003 (BIP-32/BIP-39 implementation choice — same suite, same author) and ADR-002 from Phase 2 (tsup dual CJS+ESM build strategy — already handles ESM-only deps for CJS consumers).

## Scope: All 5 Packages

| Package           | CLAUDE.md pin (v1) | Upgraded to (v2) | Current version | Last published | Author     |
|-------------------|--------------------|------------------|-----------------|----------------|------------|
| `@noble/curves`   | `^1.8`             | `^2.x`           | `2.2.0`         | 2026-04-12     | paulmillr  |
| `@noble/hashes`   | `^1.7`             | `^2.x`           | `2.2.0`         | 2026-04-11     | paulmillr  |
| `@noble/ciphers`  | `^1.x`             | `^2.x`           | `2.2.0`         | 2026-04-11     | paulmillr  |
| `@scure/bip39`    | `^1.5`             | `^2.x`           | `2.2.0`         | 2026-04-21     | paulmillr  |
| `@scure/bip32`    | `^1.6`             | `^2.x`           | `2.2.0`         | 2026-04-21     | paulmillr  |

All five packages share the same author (Paul Miller — GitHub `paulmillr`), the same audit story (Cure53 September 2024 covered the suite-level v2.x release), and the same distribution pattern (ESM-only in v2). This is intentional — the `noble`/`scure` suite is designed as a coherent cryptographic ecosystem with synchronized version bumps.

## Decision Drivers

- **Security:** v2 is the currently maintained and audited series; v1.x is in maintenance mode and is unlikely to receive new security patches. The Cure53 September 2024 audit specifically covered the v2.x release line.
- **Consistency:** using v1 and v2 of different `noble`/`scure` packages in the same project is structurally inconsistent — they share authors, audit coverage, and release cadence. A partial upgrade creates a version matrix that has no precedent in the ecosystem.
- **CJS compatibility is handled:** ESM-only distribution would be a blocker if `hd-wallet-core` shipped raw `@noble`/`@scure` imports through its public API, but Phase 2 ADR-002 already committed `hd-wallet-core` to a tsup dual CJS+ESM build that inlines ESM-only deps into the CJS distribution. There is no consumer-visible breaking change.
- **Forward path:** the BIP-32 and BIP-39 specs ship with v2 examples (`.js` extensions in imports, explicit `wordlist`/`versions` parameters); writing the implementation against v1 would require backporting these examples and producing internal code that contradicts the published specs.

## Considered Options

- Stay on v1.x for all 5 packages (status quo)
- **Upgrade all 5 packages to v2.x in lockstep** (recommended)
- Upgrade `@noble/curves` only (partial)

## Decision Outcome

**Chosen:** upgrade all 5 `noble`/`scure` packages to `^2.x` simultaneously. This matches the ecosystem's lockstep upgrade pattern, keeps the project on the audited series, and avoids a multi-version matrix that has no precedent. CLAUDE.md (`hd-wallet-core` tech stack table) is updated in plan 03-03 Task 7 to reflect the new pins.

## Pros and Cons of the Options

### Upgrade all 5 (chosen)

**Pros:**
- Current Cure53 September 2024 audit coverage — v2.x is the audited series
- Consistent pinning strategy across the entire cryptographic supply chain
- Single upgrade event — one PR, one set of test runs, one ADR
- Matches the ecosystem convention (Paul Miller publishes lockstep version bumps; major consumers like viem upgrade in lockstep)
- The three v2 API changes (documented in Consequences below) are addressable at well-defined boundaries inside `hd-wallet-core` — wordlist import in `generateMnemonic` wrapper, `MAINNET_VERSIONS`/`TESTNET_VERSIONS` constants for `HDKey.fromMasterSeed`, and `.js` extension in scrypt import

**Cons:**
- ESM-only distribution — requires Node.js 20+ for native ESM, or tsup bundling for CJS consumers (handled by ADR-002)
- Three breaking API changes to absorb in implementation code (wordlist explicit, Versions required, `.js` import extension)
- CLAUDE.md update required — the source of truth for the project tech stack must reflect the new pins, otherwise readers will be confused

### Stay on v1 (status quo)

**Pros:**
- No migration effort
- Code can be written against the CLAUDE.md tech stack table as-is

**Cons:**
- **v1 is no longer the actively-maintained or audited series** — Cure53 September 2024 audit targets v2.x; v1 receives only critical-CVE patches if any
- Risk of undiscovered vulnerabilities in the unmaintained series — historically, the `noble` suite has had clean security history, but the underlying point is that the upstream maintainer's attention is on v2
- Forces internal documentation to diverge from upstream: the BIP-32 and BIP-39 specs already include v2 conventions (`.js` import extension, explicit wordlist, required `Versions`) — staying on v1 would require backporting all of these examples to the v1 API
- Inevitable future upgrade — the question is "now in a coordinated way" vs "later under pressure"

### Upgrade `@noble/curves` only (partial)

**Pros:**
- Smaller blast radius — only the curves package changes
- Could be justified if v2 of the other packages introduced a breaking change that did not exist in `@noble/curves`

**Cons:**
- **Inconsistent pinning** — `@noble/curves` v2 paired with `@scure/bip39` v1, `@scure/bip32` v1, `@noble/hashes` v1, `@noble/ciphers` v1 creates a version matrix with no precedent in the ecosystem
- All five packages are maintained by the same author and upgrade in lockstep — partial upgrade fights the upstream convention
- `@scure/bip32` internally depends on `@noble/curves` (it transits the secp256k1 dependency through its peer deps); pinning to a different major version creates duplicate-dependency tree-shaking failures and potential type-incompatibility errors at compile time
- The three v2 API changes are mostly in `@scure` (wordlist, Versions) and `@noble/hashes` (`.js` extension) — upgrading `@noble/curves` alone does NOT eliminate those breaking changes, it just defers them

---

## Consequences

### 1. ESM-only distribution (handled by ADR-002)

All five v2 packages are ESM-only. They cannot be `require()`'d directly from a CJS module. The mitigation is the tsup dual CJS+ESM output strategy committed in Phase 2 ADR-002: `hd-wallet-core` builds via tsup, which inlines the ESM-only deps into the CJS distribution so that CJS consumers see a working `require('hd-wallet-core')` without seeing the underlying ESM-only deps.

No consumer-visible API change.

### 2. API changes affecting executors (three breaking v2 changes)

Document these three v2 changes for the implementation phase (the executor writing the actual code must know them):

#### a. `@scure/bip39` — wordlist NOT auto-imported

```typescript
// v1 (broken in v2):
import { generateMnemonic } from '@scure/bip39';
const mnemonic = generateMnemonic(128);

// v2 (required):
import { generateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
const mnemonic = generateMnemonic(wordlist, 128);
```

The wordlist parameter is required on `generateMnemonic`, `validateMnemonic`, `entropyToMnemonic`, and `mnemonicToEntropy`. The import path `@scure/bip39/wordlists/english.js` requires the `.js` extension in ESM module resolution. `hd-wallet-core` hard-binds the English wordlist inside its `generateMnemonic` wrapper so consumers never see the v2 wordlist parameter.

#### b. `@scure/bip32` — `Versions` parameter is REQUIRED

```typescript
// v1 (broken in v2):
import { HDKey } from '@scure/bip32';
const master = HDKey.fromMasterSeed(seed);

// v2 (required):
import { HDKey } from '@scure/bip32';
const MAINNET_VERSIONS = { private: 0x0488ade4, public: 0x0488b21e };
const master = HDKey.fromMasterSeed(seed, MAINNET_VERSIONS);
```

Calling `HDKey.fromMasterSeed(seed)` with no second argument in v2 throws `TypeError: Cannot read properties of undefined (reading 'private')`. `hd-wallet-core` defines `MAINNET_VERSIONS` and `TESTNET_VERSIONS` as constants at the module boundary and uses them at every call site (per HDWL-03 §Master Key Generation).

#### c. `@noble/hashes` — import path uses `.js` extension

```typescript
// v1 (broken in v2):
import { scrypt } from '@noble/hashes/scrypt';

// v2 (required):
import { scrypt } from '@noble/hashes/scrypt.js';
```

The `.js` extension is mandatory in v2 because `@noble/hashes` ships native ESM with explicit file paths. The TypeScript source uses `.js` even though the file on disk is `.ts`; this is the standard ESM-with-TypeScript convention enabled by `"moduleResolution": "bundler"` or `"nodenext"` in `tsconfig.json`. Same convention applies to `@noble/ciphers/aes` and `@noble/ciphers/utils`.

The same convention also applies to `@scure/bip39/wordlists/english.js` (see (a) above).

### 3. CLAUDE.md update (D-04 — in scope for Phase 3)

This upgrade is explicitly in scope for Phase 3 per D-04. CLAUDE.md's `hd-wallet-core` tech stack table is updated in plan 03-03 Task 7 to reflect the v2.x pins:

| Package          | New CLAUDE.md pin |
|------------------|-------------------|
| `@scure/bip39`   | `^2.x`            |
| `@scure/bip32`   | `^2.x`            |
| `@noble/curves`  | `^2.x`            |
| `@noble/hashes`  | `^2.x`            |
| `@noble/ciphers` | `^2.x`            |

The "Why" column for these rows is updated to note: "v2 — entire `noble`/`scure` ecosystem upgraded simultaneously in Phase 3 (ADR-005). ESM-only; CJS consumers use tsup-bundled output." This makes the upgrade visible to future readers of CLAUDE.md without requiring them to dig through the ADR.

The Phase 2 `crypto-utils` table also lists `@noble/curves` at `^1.8` and `@noble/hashes` at `^1.7`. Phase 2 ADR-001 documents the choice of `@noble/curves`; that ADR's §Consequences §ESM-only-in-v2 already notes the possibility of upgrading to v2 in a future phase. This ADR-005 is that future phase. Phase 2's table is also updated to v2 pins for consistency.

### 4. Single-supply-chain story (continued from ADR-003)

All five packages share the same `paulmillr` GitHub account, the same audit firm (Cure53), and the same release cadence. The concentration risk (one author, one suite) is mitigated by:

- GitHub's account security features (2FA, signed commits, OIDC-based npm publish)
- Broad ecosystem review of every release (viem, wagmi, RainbowKit, permissionless.js, MetaMask, and others all consume these packages and would notice anomalies)
- Cure53's continued audit coverage of the suite

This trade-off was accepted in ADR-003 §Consequences §5 and is reaffirmed here.

### 5. No deprecation timeline for v1

Paul Miller has not published a formal v1 deprecation timeline. Practically, v1 is unmaintained but not yet marked as `deprecated` in the npm registry. Consumers can still install v1 — but the audit, the documentation, and the upstream attention have moved to v2. `hd-wallet-core` matches that move.

---

## Cross-References

- ADR-003 (plan 03-03): the `@scure/bip39` + `@scure/bip32` choice — same packages, same audit story; this ADR extends the v2 commitment to the full suite
- ADR-004 (plan 03-03): the AES-256-GCM + scrypt choice — uses `@noble/ciphers` and `@noble/hashes`, both upgraded in scope of this ADR
- Phase 2 ADR-001 (`02-crypto-utils/specs/07-adr-001-noble-curves.md`): the original `@noble/curves` choice; §Consequences §ESM-only-in-v2 anticipated this upgrade
- Phase 2 ADR-002 (tsup CJS+ESM build): the build strategy that makes v2's ESM-only distribution invisible to CJS consumers
- HDWL-02 (BIP-39 spec, plan 03-01): documents the v2 wordlist convention
- HDWL-03 (BIP-32/44 spec, plan 03-01): documents the v2 `Versions` requirement
- HDWL-04 (Keystore spec, plan 03-02): documents the v2 `.js` extension in scrypt and ciphers imports
- CLAUDE.md §"Project 2: hd-wallet-core (HD Wallet TypeScript Library)" — the project tech stack table; updated by plan 03-03 Task 7
- 03-RESEARCH.md §"CLAUDE.md VERSION DRIFT NOTE" — the research finding that motivated this ADR
