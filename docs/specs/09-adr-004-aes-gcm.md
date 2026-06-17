---
date: 2026-05-16
status: accepted
tags: [adr, hd-wallet-core, cryptography, keystore]
---

# ADR-004: Why AES-256-GCM + scrypt Over Alternatives

**Status:** Accepted
**Date:** 2026-05-16
**Requirement:** HDWL-08

---

## Context and Problem Statement

`hd-wallet-core` ships an at-rest encryption format for private keys (`.keystore.json`, normatively specified in HDWL-04). The format encrypts a 32-byte secp256k1 private key under a user-chosen password, with the encrypted blob stored as a JSON file that the user can copy to a backup, sync via a password manager attachment, or move between machines.

The cryptographic choices for this format must satisfy three correctness requirements simultaneously:

1. **Confidentiality** — an attacker who exfiltrates the keystore file but does not know the password cannot recover the private key.
2. **Authenticity** — any tampering with the ciphertext, the IV, the salt, the version field, or the kdf field is detected on decrypt and fails closed. The decryption function MUST NOT return wrong-but-valid-looking bytes (which an unauthenticated cipher like AES-CBC would).
3. **Password stretching** — passwords are weak (low entropy, reused across services, ~30–40 bits of brute-force resistance for "good" passwords). The KDF must be slow enough and memory-hard enough that brute-forcing the password is economically painful even at scale.

CLAUDE.md's `hd-wallet-core` tech stack originally listed PBKDF2 (via `@noble/hashes`) as the implied KDF. This ADR documents the deviation to scrypt and the broader cipher/KDF choice.

The choice has two axes: the symmetric cipher (which transforms plaintext into ciphertext) and the KDF (which transforms the password into the symmetric key). Both decisions are documented together because they interact: AES-256-GCM requires a 256-bit key, which determines the KDF output length; the KDF's iteration count determines the per-unlock UX latency, which interacts with the cipher's speed.

## Decision Drivers

- **Authenticated encryption (AEAD):** the cipher MUST detect ciphertext tampering without requiring a separate HMAC computation. Encrypt-then-MAC patterns are correct in theory but error-prone in implementation (canonicalization, length-extension protection, MAC verification before decrypt order).
- **Memory-hard KDF:** the KDF MUST be resistant to GPU and ASIC brute-force. PBKDF2 is fast on GPU; an attacker with a single off-the-shelf GPU can try billions of passwords per second against PBKDF2. Memory-hardness defeats this by requiring the attacker to allocate large amounts of RAM per attempt.
- **Native support in the `@noble` ecosystem:** every primitive should come from the same audited suite (`@noble/ciphers` for AEAD, `@noble/hashes` for the KDF) to minimize the supply-chain attack surface and keep the audit story coherent.
- **GCM nonce-size constraints:** if AES-GCM is chosen, the nonce is 96 bits per the standard, and reuse with the same key destroys both confidentiality and authentication (documented in Consequences below).
- **MetaMask Web3 Secret Storage compatibility (informational):** MetaMask's keystore format uses AES-128-CTR + SHA3-256 MAC; the `hd-wallet-core` format is intentionally different (cleaner AEAD design) but the comparison is documented for readers familiar with the MetaMask format.
- **Per-unlock UX latency:** keystore decryption is in the interactive path of `hd-wallet sign` and `hd-wallet derive`. A KDF that takes >1 second is bad UX; a KDF that completes in <50 ms is too fast for password stretching.

## Considered Options

### Symmetric Cipher

- **AES-256-GCM** (recommended)
- AES-256-CBC + HMAC-SHA256 (encrypt-then-MAC pattern)
- ChaCha20-Poly1305

### KDF (Key Derivation Function)

- **scrypt** (recommended)
- PBKDF2-HMAC-SHA512 (CLAUDE.md original default)
- argon2 / argon2id

## Decision Outcome

**Chosen:** AES-256-GCM (symmetric cipher) + scrypt with parameters `N = 2¹⁴, r = 8, p = 1, dkLen = 32` (KDF).

Both primitives come from the `@noble` suite — `gcm` from `@noble/ciphers/aes`, `scrypt` from `@noble/hashes/scrypt.js` — keeping the audit story coherent (see ADR-003 for the audit table). The combination provides authenticated encryption under a memory-hard-derived key, with per-unlock latency in the ~100–250 ms range on a 2020-era laptop (acceptable for interactive CLI use).

## Pros and Cons: Cipher Options

### AES-256-GCM (chosen)

**Cipher comparison table:**

| Dimension                            | AES-256-GCM                                | AES-256-CBC + HMAC                | ChaCha20-Poly1305                       |
|--------------------------------------|--------------------------------------------|-----------------------------------|-----------------------------------------|
| Type                                 | AEAD (single-pass)                         | Unauthenticated + separate MAC    | AEAD (single-pass)                      |
| Built-in integrity                   | Yes — 128-bit auth tag                     | No — requires HMAC-SHA256 pairing | Yes — 128-bit Poly1305 tag              |
| Nonce / IV size                      | 96 bits (12 bytes) — standard GCM          | 128 bits (16 bytes) random IV     | 96 bits (12 bytes)                      |
| Auth tag                             | 16 bytes appended to ciphertext            | n/a (separate MAC field)          | 16 bytes appended to ciphertext         |
| `@noble/ciphers` support             | `gcm` from `@noble/ciphers/aes` (audited)  | `cbc` available; HMAC via hashes  | `chacha20poly1305` (audited Sep 2024)   |
| Hardware acceleration                | AES-NI on Intel/ARM (fast in HW + SW)      | AES-NI on Intel/ARM               | None — software-only (constant-time)    |
| Tampering detection                  | Returns no plaintext on tag failure         | Two-step (verify MAC, then decrypt) | Returns no plaintext on tag failure    |
| MetaMask Web3 Secret Storage uses    | No (MetaMask uses AES-128-CTR + SHA3 MAC)  | No                                | No                                      |
| Recognition in Ethereum keystore lit | High — JSON Web Encryption uses A256GCM    | Common (older keystore formats)   | Lower (more common in TLS / Wireguard)  |

**Pros:**
- AEAD — confidentiality and integrity in a single primitive, no separate MAC plumbing
- `@noble/ciphers` `gcm` is audited (Cure53 September 2024)
- AES-NI hardware acceleration on every Intel/AMD chip since 2010 and every ARM Cortex-A53+ — fast even in software fallback
- Widely recognized in the Ethereum keystore ecosystem (JWE A256GCM, Geth keystore v3 alternatives)
- Tag-before-plaintext-return semantics make tampering detection automatic; no developer-error pattern where the MAC check is forgotten or done after decrypt
- 12-byte nonce is small, fits cleanly into the keystore JSON

**Cons:**
- **IV reuse is catastrophic** (see Consequences §IV Reuse below). The 96-bit nonce size means the birthday-bound collision probability is non-trivial after ~2⁴⁸ encryptions with the same key — not a concern for keystore use (one encryption per file), but a known constraint that must be documented for executors.
- Hardware acceleration is fast but not constant-time on every CPU; T-table-based AES implementations can leak via cache timing. `@noble/ciphers` uses bit-sliced or constant-time AES; this risk is mitigated in our supply chain.
- The auth tag is appended to the ciphertext output (per `@noble/ciphers` API); the implementation must split the output before storing in the keystore JSON. This is documented in HDWL-04 §Encryption Workflow as a NORMATIVE rule because the splitting step is easy to miss.

### AES-256-CBC + HMAC-SHA256

**Pros:**
- AES-CBC is well-understood and widely supported
- Used by older keystore formats (Geth v1, some web wallets)

**Cons:**
- Unauthenticated by itself — requires an explicit HMAC-SHA256 over the ciphertext
- Encrypt-then-MAC pattern is correct but error-prone: implementations frequently get the canonicalization wrong (does the MAC cover the IV? the salt? the version field?) or forget to verify the MAC before decrypting
- Padding oracle attacks on CBC are a known class of vulnerabilities — even a correct implementation that branches differently on padding-failure vs MAC-failure leaks information
- Returns wrong-but-valid-looking bytes on bit-flip if MAC verification is skipped or done in wrong order — exactly the failure mode AES-GCM eliminates by design
- Two primitives to track (CBC + HMAC) instead of one (GCM) — more surface area for bugs

### ChaCha20-Poly1305

**Pros:**
- AEAD with the same single-pass tampering detection as GCM
- Better on mobile / older ARM CPUs without AES-NI (e.g., some Cortex-A7) — constant-time software implementation is competitive with AES-NI
- `@noble/ciphers` includes a Cure53-audited implementation
- Used by Wireguard, TLS 1.3, modern messengers — well-vetted

**Cons:**
- Less recognized in the Ethereum keystore ecosystem — JSON Web Encryption defaults to A256GCM; Geth keystore v3 uses AES-CTR; consumers reading our keystore format would have an extra cognitive load wondering "why ChaCha?"
- No AES-NI hardware acceleration on x86 / ARM A53+ — slightly slower on the laptops that dominate the `hd-wallet-core` target audience (developers running a CLI)
- Not chosen here because the AES-GCM choice is more idiomatic for "encrypt a private key for an Ethereum wallet" — but ChaCha20-Poly1305 would be a valid alternative and would not be a regression if a future ADR pivots

## Pros and Cons: KDF Options

### scrypt (chosen)

**KDF comparison table:**

| Dimension                    | scrypt                                                       | PBKDF2-HMAC-SHA512                                           | argon2id                                                     |
|------------------------------|--------------------------------------------------------------|--------------------------------------------------------------|--------------------------------------------------------------|
| Memory-hard                  | Yes — `N × r × 128` bytes per derivation                     | No — constant memory                                          | Yes — memory parameter `m`                                    |
| Standard reference           | RFC 7914                                                     | RFC 2898                                                      | RFC 9106 (2021)                                              |
| GPU resistance               | High — 16 MB RAM per attempt at `N=2¹⁴`                       | Low — single-pass HMAC, fully parallelizable on GPU           | Highest — purpose-built against GPU + side-channel attacks    |
| Recommended parameters       | RFC 7914: `N=2¹⁴, r=8, p=1` (interactive login)               | NIST: ≥ 600,000 iterations for HMAC-SHA512 (2023)             | RFC 9106: `m=64 MiB, t=3, p=4` (interactive)                  |
| Per-unlock latency           | ~100–250 ms on 2020 laptop (`N=2¹⁴`)                          | ~50 ms at 600K iters; weak against GPU                        | ~250–500 ms at recommended params                             |
| `@noble/hashes` support      | `scrypt` from `@noble/hashes/scrypt.js` (audited Sep 2024)    | `pbkdf2` from `@noble/hashes/pbkdf2.js` (audited)             | NOT IN `@noble/hashes` — would require a new dependency       |
| Native bindings              | None (pure JS in `@noble/hashes`)                             | None                                                          | Most argon2 impls (node-argon2) require native bindings        |
| BIP-39 seed derivation       | n/a (BIP-39 uses PBKDF2)                                     | Used by BIP-39 spec at 2048 iters (different use case)        | n/a                                                          |
| Bitcoin / Ethereum precedent | BIP-38 (encrypted private key), Geth keystore v3              | BIP-39 seed derivation, older keystore formats                 | None in mainstream Ethereum wallet formats                    |

**Pros:**
- Memory-hard: `N=2¹⁴, r=8` requires ~16 MiB RAM per attempt; a GPU attacker that can run 10,000 PBKDF2 attempts per second drops to ~100 scrypt attempts per second
- Native in `@noble/hashes` — no new dependency, no native bindings
- RFC 7914 is the canonical reference; the `N=2¹⁴, r=8, p=1` parameter set is the "interactive login" sweet spot
- Per-unlock latency is acceptable for a CLI (~100–250 ms — the user is typing a password and pressing enter)
- Used by Geth keystore v3 — recognized in the Ethereum keystore ecosystem
- Forward-compatible: a future `version: 2` keystore can keep scrypt and bump to `N=2²⁰` (~1 GiB RAM, ~5 s) for cold-storage use cases without changing the format

**Cons:**
- Cache-timing side channels on `N`-block scrypt are a known theoretical concern; mitigated by `@noble/hashes` constant-time implementation
- Not as memory-hard as argon2 at equal latency — argon2 is the post-2015 state of the art; scrypt (2009) is the 2010-era state of the art

### PBKDF2-HMAC-SHA512 (CLAUDE.md original default)

**Pros:**
- Universally available in `@noble/hashes`, every cryptography library, every language standard library
- Used by BIP-39 for seed derivation (different use case — see Consequences §PBKDF2 deviation note)
- Acceptable for password stretching at high iteration counts (≥ 600,000 per NIST 2023 guidance)

**Cons:**
- **Not memory-hard** — fully parallelizable on GPU; a single off-the-shelf GPU can try billions of PBKDF2 attempts per second
- At 2048 iterations (BIP-39's number — `hd-wallet-core` would NOT use this for keystore KDF; this row is for comparison only), brute-force is essentially free on GPU
- At 600,000 iterations, per-unlock latency on the user's laptop becomes ~500 ms — slower than scrypt at equivalent security
- Choosing PBKDF2 for a keystore KDF in 2026 is a known weak choice — flagged by every recent security review of Ethereum wallet keystores (e.g., MetaMask's own keystore documentation discourages PBKDF2 for new designs)

### argon2 / argon2id

**Pros:**
- Best-in-class memory-hard KDF — won the Password Hashing Competition (2015)
- argon2id (hybrid mode) is the recommended variant per OWASP
- Resistant to side-channel attacks (data-independent memory access in argon2id's first half)
- RFC 9106 is the current canonical reference

**Cons:**
- **NOT available in `@noble/hashes`** — adopting argon2 means adding a new dependency (`node-argon2`, `argon2-browser`, or `@noble/argon2` if/when it ships) to the `hd-wallet-core` supply chain
- Most argon2 implementations for Node use native bindings (`node-argon2`), which fail to install on Render free tier and on some ARM CI runners — exactly the constraint that drove `@scure`/`@noble` choices throughout this project
- Pure-JS argon2 implementations exist but are not Cure53-audited
- Overkill for a portfolio-grade keystore — scrypt at `N=2¹⁴` is already memory-hard enough that the brute-force economics favor the user; argon2 would be more secure but the marginal security gain does not justify the supply-chain cost
- No existing Ethereum keystore format uses argon2; choosing it would create a non-interoperable format with no precedent

---

## Consequences

Accepted trade-offs of choosing AES-256-GCM + scrypt:

### 1. PBKDF2 deviation note (D-11)

> **CLAUDE.md deviation:** CLAUDE.md listed PBKDF2 as the default KDF for `@noble/hashes` usage in the `hd-wallet-core` tech stack table. This ADR documents why scrypt is the correct choice for a keystore KDF: memory-hardness is a material security improvement for password-to-key derivation. BIP-39 seed derivation correctly uses PBKDF2 (2048 rounds) — that is a different use case, where the input is already-high-entropy mnemonic material being stretched into a deterministic 64-byte seed, not a low-entropy password being stretched against a brute-force attacker. The two PBKDF2 use cases are not interchangeable. This deviation was discussed and accepted during Phase 3 planning (D-11) and is documented here as the rationale for the implementation choice.

### 2. IV reuse is catastrophic (cross-reference: HDWL-04 §IV Freshness)

> **NORMATIVE — DO NOT REUSE IVs:** The 12-byte IV passed to `gcm(key, iv).encrypt()` MUST be generated fresh from a cryptographically secure source (`randomBytes(12)` from `@noble/ciphers/utils`) immediately before EVERY encryption. The IV value MUST NOT be cached, hardcoded, reused across keystores, or derived deterministically from the password.

IV reuse in AES-GCM destroys BOTH guarantees the cipher provides:

1. **Confidentiality is broken.** AES-GCM is a stream cipher built on AES-CTR mode. The IV (combined with a counter) is fed through AES to produce a keystream, and the keystream is XORed with the plaintext to produce the ciphertext. If two plaintexts `P1` and `P2` are encrypted with the same key+IV, they produce ciphertexts `C1 = P1 ⊕ KS` and `C2 = P2 ⊕ KS` using the *same* keystream `KS`. An attacker computes `C1 ⊕ C2 = P1 ⊕ P2`, which reveals the XOR of the two plaintexts. For low-entropy or related plaintexts (e.g., two private keys for the same user — both 32-byte secp256k1 scalars with the same statistical profile), this XOR is often enough to recover both.

2. **Authentication is broken.** AES-GCM's authentication tag is computed via GHASH, a polynomial hash whose authentication key `H` is derived from the cipher key. When an IV is reused, an attacker who has observed two ciphertexts under the same key+IV can solve for `H` — the authentication key — and from then on forge authentication tags for ARBITRARY messages under that key. This is a total break: not just "the attacker learns something," but "the attacker can produce valid-looking keystore files that decrypt to private keys of their choice."

A single IV reuse is one too many. There is no "small leak" version of this failure mode.

**See also:** HDWL-04 §IV Freshness for the implementation contract and the IV-reuse sentinel test prescribed in HDWL-07 §Section 5.

### 3. scrypt `N=2¹⁴` latency budget

The chosen parameters (`N=2¹⁴, r=8, p=1, dkLen=32`) produce a ~100–250 ms keystore decrypt on a 2020-era laptop. This is acceptable for interactive CLI use:

- A user typing a password and pressing enter expects < 1 second feedback
- Scripts that decrypt the keystore once at startup pay the latency once
- Batch operations (deriving 100 child addresses) decrypt the keystore once and derive in-memory — the latency does not multiply

For cold-storage use cases that prefer higher security at higher latency cost, a future keystore `version: 2` could keep scrypt and bump to `N=2²⁰` (~1 GiB RAM, ~5 s per decrypt). The current `version: 1` design is the interactive sweet spot.

### 4. `@noble/ciphers` `gcm()` output split (HDWL-04 cross-reference)

`@noble/ciphers` `gcm(key, iv).encrypt()` returns the ciphertext with the 16-byte authentication tag **APPENDED** to it as a single `Uint8Array`. The implementation MUST split the output before storing in the keystore JSON:

```typescript
const encrypted = gcm(key, iv).encrypt(plaintext);
const ciphertext = encrypted.slice(0, encrypted.length - 16);
const authTag    = encrypted.slice(-16);
```

This is documented as a NORMATIVE rule in HDWL-04 §Encryption Workflow because the splitting step is easy to miss and produces a silently broken keystore (decryption fails 100% of the time regardless of password). The TDD spec (HDWL-07) includes a positive control: round-trip encrypt-then-decrypt of the portfolio mnemonic's derived private key.

### 5. Same audit story as ADR-003

`@noble/ciphers` and `@noble/hashes` are part of the same Paul Miller `@noble`/`@scure` suite as `@noble/curves`, `@scure/bip39`, and `@scure/bip32` (see ADR-003). Cure53 September 2024 audit covered `@noble/ciphers` v2.x series; the same audit covered the `@noble/hashes` scrypt module. This single-supply-chain story is intentional — see ADR-003 §Consequences for the rationale.

### 6. Forward compatibility

The keystore format (HDWL-04 §Keystore JSON Format) includes a `kdf` field that today is the literal string `"scrypt"`. A future `version: 2` could keep scrypt (with higher `N`) or pivot to argon2id if the security landscape shifts. The discriminator is explicit so the parser branches on the `kdf` field, not on version-implied conventions. This forward-compatibility commitment is part of the keystore design even though no pivot is planned.

---

## Cross-References

- ADR-003 (plan 03-03): `@scure/bip39` + `@scure/bip32` choice — same audit story extends to `@noble/ciphers` + `@noble/hashes`
- ADR-005 (plan 03-03): the full `noble`/`scure` v2 ecosystem upgrade rationale
- HDWL-04 (Keystore spec, plan 03-02): the normative keystore format contract; the IV Freshness section is cross-referenced from §Consequences above
- HDWL-07 (TDD spec, plan 03-03): Section 5 contains the round-trip test and the IV-reuse sentinel test that gate this ADR's correctness
- CLAUDE.md §"Project 2: hd-wallet-core" — the project tech stack table; the PBKDF2-to-scrypt deviation is documented in §Consequences §PBKDF2 deviation note above

---

## Amendment — Phase 20 (2026-06-17): N = 2^14 → N = 2^17

**Status:** Accepted (amendment to ADR-004, 2026-05-16)
**Requirement:** HDWL-06, D-01

### What Changed

The normative scrypt parameter `N` is updated from `2^14` (16,384) to `2^17` (131,072).
`PRODUCTION_KDF_PARAMS` in `src/keystore.ts` is the single source of truth.

### Why

The 2017 RFC 7914 §2 recommendation of `N = 16384` targeted interactive logins with <1s
latency on 2016-era hardware. The 2025 OWASP Password Storage Cheat Sheet recommends
`N ≥ 131072` for new systems, reflecting both stronger hardware available to attackers
and the shift toward using keystores for long-lived credential storage rather than
session authentication.

The memory cost increases from 128 × N × r = 16 MiB to 128 MiB per derivation.
Per-unlock latency increases from ~100ms to ~500ms–1s on a 2024 laptop. This is
acceptable for a CLI tool that decrypts once per invocation. It is NOT acceptable for
a server that decrypts on every request — a future `version: 2` could store `N` in the
keystore JSON to allow per-keystore parameter selection.

### Compatibility

Breaking change. Keystores encrypted with `0.1.0` (N=2^14) will fail to decrypt with
`1.0.0` because the derived key will differ. Since `hd-wallet-core@0.1.0` was
pre-release with no stable consumers, this is acceptable. The `1.0.0` release codifies
N=2^17 as the normative default.

### Testability

`encryptKeystore` accepts an optional `kdfParams` argument for test speed. Tests that
do not require the default N must pass `{ N: 2, r: 1, p: 1, dkLen: 32 }`. At minimum
one test MUST use the default to assert `PRODUCTION_KDF_PARAMS.N === 131072`.
