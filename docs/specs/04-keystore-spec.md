# Keystore Spec — hd-wallet-core

**Artifact:** HDWL-04
**Phase:** 3 — hd-wallet-core
**Plan:** 03-02

---

## Overview

Private keys are bearer credentials. Anyone who reads them controls the funds derived from them. Storing them on disk in plaintext — or in a text file the operating system can swap to disk, index in Spotlight/locate, or back up unencrypted to iCloud — is the single most consequential mistake a wallet library can enable.

The keystore format defined here solves three problems at once:

1. **Confidentiality** — the private key is encrypted with AES-256-GCM under a key derived from the user's password. An attacker who steals the keystore file but does not know the password cannot recover the key.
2. **Authenticity** — AES-GCM is an AEAD (Authenticated Encryption with Associated Data) cipher. Any tampering with the ciphertext (bit-flip, truncation, append) is detected on decryption and fails closed.
3. **Password stretching** — passwords are weak (low entropy, often reused). scrypt is a memory-hard KDF: an attacker brute-forcing the password must allocate large amounts of RAM per attempt, which defeats GPU/ASIC parallelization.

This spec is the normative contract between the `hd-wallet-core` library and the `hd-wallet sign --keystore <path>` CLI command (HDWL-06). Any consumer that produces or consumes `.keystore.json` files MUST follow the format and rules below verbatim.

---

## Keystore JSON Format (D-09)

> **NORMATIVE:** The keystore file is a single JSON object with the following shape:
>
> ```json
> {
>   "version": 1,
>   "kdf": "scrypt",
>   "salt": "0x{64-hex-chars}",
>   "iv": "0x{24-hex-chars}",
>   "authTag": "0x{32-hex-chars}",
>   "ciphertext": "0x{variable-hex}"
> }
> ```
>
> All byte-valued fields MUST be `0x`-prefixed lowercase hexadecimal strings. The `version` field MUST be the literal integer `1`. The `kdf` field MUST be the literal string `"scrypt"`. The file extension MUST be `.keystore.json` (D-10).

### Field Reference

| Field        | Type    | Size                  | Source                                     |
| ------------ | ------- | --------------------- | ------------------------------------------ |
| `version`    | integer | n/a                   | Literal `1`. Reserved for forward-compat.  |
| `kdf`        | string  | n/a                   | Literal `"scrypt"`. Reserved for ADR pivot.|
| `salt`       | hex     | 32 bytes (64 hex)     | `randomBytes(32)` — fresh per keystore     |
| `iv`         | hex     | 12 bytes (24 hex)     | `randomBytes(12)` — fresh per encryption   |
| `authTag`    | hex     | 16 bytes (32 hex)     | Last 16 bytes of `gcm().encrypt()` output  |
| `ciphertext` | hex     | variable (key length) | `gcm().encrypt()` output minus last 16 B   |

### Concrete Example

```json
{
  "version": 1,
  "kdf": "scrypt",
  "salt": "0x9f3c4e2d1a8b7c6e5d4c3b2a1908f7e6d5c4b3a29180716253443536271809ab",
  "iv": "0xa1b2c3d4e5f60718293a4b5c",
  "authTag": "0xfedcba9876543210fedcba9876543210",
  "ciphertext": "0x4e8a1f5b2d3c7e6a9f0b1c2d3e4f5a6b7c8d9e0fa1b2c3d4e5f60718293a4b5c"
}
```

The `version` field enables future format migrations. A future `version: 2` could swap the KDF, add associated data to GCM, or change the field layout. Consumers MUST reject any unknown `version` value rather than guessing.

The `kdf` field is denormalized with `version` deliberately. Today both are constants; a future spec revision could keep `version: 1` and introduce `"kdf": "argon2id"` if the security landscape shifts. The discriminator is explicit so the parser branches on `kdf`, not on schema inference.

---

## Field Layout: Binary Perspective

> **NORMATIVE:** Logically, the encrypted payload is the concatenation:
>
> `salt (32 bytes) || iv (12 bytes) || authTag (16 bytes) || ciphertext (variable)`

The keystore JSON splits this concatenation into four named fields for two reasons: (1) human readability — a developer inspecting a `.keystore.json` file in their editor can see what each field is without a binary viewer; and (2) tolerance to future field additions — adding `kdfparams` (for scrypt N/r/p) in a `version: 2` does not break the field-by-name addressing model that adding a field to a concatenated binary blob would.

When the implementation needs to round-trip the encrypted payload (e.g., for an HMAC over the keystore body), it MUST reassemble in the binary order shown above. The salt is first because it is part of the KDF input; the IV/authTag/ciphertext follow because they are part of the AEAD output. This ordering matches the order of operations: derive key with salt → encrypt with IV → produce ciphertext+tag.

---

## KDF: scrypt (D-11)

> **NORMATIVE:** The KDF MUST be scrypt with parameters `N = 2^14 (16384)`, `r = 8`, `p = 1`, `dkLen = 32`. The salt MUST be 32 bytes from a cryptographically secure source. The output is a 32-byte (256-bit) AES key.

Why these parameters: RFC 7914 §2 ("Scrypt PBKDF") recommends `N = 16384, r = 8, p = 1` for interactive login use cases — the case where a human is typing a password and waiting under one second for the keystore to unlock. The memory cost is approximately `128 × N × r = 16 MiB` per derivation, which is large enough to make GPU brute-force economically painful and small enough that a single derivation completes in ~100ms on a 2020-era laptop.

A future ADR (or `version: 2`) could pivot to `N = 2^20` (~1 GiB memory, ~5s derivation) for offline/cold-storage keystores. This is documented as a trade-off in ADR-004 (plan 03-03).

> **NOTE (non-normative):** The CLAUDE.md project tech stack originally listed PBKDF2 as the implied KDF. This spec deviates to scrypt for the memory-hard property. The full rationale, including a comparison table of scrypt vs PBKDF2 vs argon2, lives in ADR-004 (plan 03-03). The deviation is recorded so a reader who diffs CLAUDE.md against this spec finds the explanation immediately.

### scrypt API Reference (`@noble/hashes`)

```typescript
import { scrypt } from '@noble/hashes/scrypt.js';
// IMPORTANT: the `.js` extension is required in v2 ESM builds.
// `import { scrypt } from '@noble/hashes/scrypt'` will fail with ERR_MODULE_NOT_FOUND.

const password: string = userInput;          // arbitrary UTF-8 password
const salt: Uint8Array = randomBytes(32);    // fresh per keystore

const derivedKey: Uint8Array = scrypt(password, salt, {
  N: 2 ** 14,   // memory cost factor — 16384
  r: 8,         // block size factor
  p: 1,         // parallelization factor
  dkLen: 32,    // derived key length = 32 bytes = 256 bits (AES-256 key)
});
```

The `scrypt` function from `@noble/hashes/scrypt.js` is synchronous and pure-JS — no native bindings, no WebAssembly. There is also `scryptAsync` from the same module which yields to the event loop between rounds; the keystore code MAY use either. For a CLI tool that blocks on user input anyway, the synchronous form is simpler.

---

## Cipher: AES-256-GCM (`@noble/ciphers`)

### Encryption Workflow

> **NORMATIVE — CRITICAL IMPLEMENTATION DETAIL:** `@noble/ciphers` `gcm().encrypt()` returns the ciphertext with the 16-byte authentication tag **APPENDED** to it as a single `Uint8Array`. The tag is NOT a separate return value, NOT a property on the returned object, NOT a second array element. It is concatenated at the end.
>
> The implementation MUST split the output before storing in the keystore JSON:
>
> ```typescript
> import { gcm } from '@noble/ciphers/aes';
> import { randomBytes } from '@noble/ciphers/utils';
>
> const key: Uint8Array = derivedKey;          // 32 bytes from scrypt
> const iv: Uint8Array = randomBytes(12);      // 12 bytes — fresh per encryption
> const plaintext: Uint8Array = privateKeyBytes;
>
> const encrypted: Uint8Array = gcm(key, iv).encrypt(plaintext);
>
> // SPLIT — this is the load-bearing step
> const ciphertext: Uint8Array = encrypted.slice(0, encrypted.length - 16); // variable length
> const authTag:    Uint8Array = encrypted.slice(-16);                       // always 16 bytes
> ```
>
> Storing the unsplit `encrypted` value as `ciphertext` (with the auth tag still appended) and then computing a separate `authTag` field — for example by re-running `gcm.tagLength` or any other heuristic — will produce a keystore that decrypts to garbage. The split must happen exactly once, on the actual return value of `.encrypt()`.

Why this matters: a developer reading `gcm(key, iv).encrypt(plaintext)` and then storing the result in `ciphertext` without splitting will produce a keystore JSON where the `ciphertext` field is 16 bytes longer than the plaintext and the `authTag` field is empty, wrong, or accidentally populated from a different source. The decryption path will fail at the GCM auth check 100% of the time, regardless of password correctness. This is a silent class of bug because no test that uses the same broken encrypt-and-decrypt pair will catch it — both halves are wrong, and they round-trip on their own. The TDD spec (HDWL-07) is the only place that catches it, because the ground-truth vectors come from outside the library.

### Decryption Workflow

> **NORMATIVE:** Decryption MUST reassemble `ciphertext || authTag` (in that exact order — ciphertext first, then tag) into a single `Uint8Array` before passing to `gcm(key, iv).decrypt()`. `@noble/ciphers` expects the same input shape on decrypt as it produces on encrypt.

```typescript
import { gcm } from '@noble/ciphers/aes';

const derivedKey: Uint8Array = scrypt(password, salt, KDF_PARAMS);  // recompute from stored salt
const iv:         Uint8Array = hexToBytes(keystore.iv);
const ciphertext: Uint8Array = hexToBytes(keystore.ciphertext);
const authTag:    Uint8Array = hexToBytes(keystore.authTag);

// Reassemble — ciphertext FIRST, authTag SECOND
const combined: Uint8Array = new Uint8Array(ciphertext.length + authTag.length);
combined.set(ciphertext, 0);
combined.set(authTag, ciphertext.length);

const plaintext: Uint8Array = gcm(derivedKey, iv).decrypt(combined);
// If the password is wrong, the ciphertext was tampered, or the IV does not match
// the one used during encryption, .decrypt() THROWS. It does not return wrong-but-valid bytes.
```

The order matters. Reassembling as `authTag || ciphertext` (tag first) passes a 16-byte "ciphertext" prefix into the GCM block stream and treats the actual ciphertext bytes as a 16+N-byte tag, which fails the auth check on the very first decrypted byte. The implementation MUST verify the order by round-tripping the canonical TDD vector (HDWL-07) before treating the code as correct.

### Authentication on Decrypt

`gcm().decrypt()` verifies the authentication tag **before** returning plaintext. If the tag check fails — for any reason: wrong password (derives a different key, which fails the tag), tampered ciphertext (one bit flip is detected), wrong IV — the call throws synchronously. There is no path where `.decrypt()` returns the plaintext-shaped buffer with corrupted contents. This is the property that distinguishes AES-GCM from AES-CBC: a CBC ciphertext with a bit-flip decrypts to garbage that looks like a valid private key, which the caller then accepts.

---

## IV Freshness

> **NORMATIVE — DO NOT REUSE IVs:** The 12-byte IV MUST be generated by a cryptographically secure source (`randomBytes(12)` from `@noble/ciphers/utils` or the platform CSPRNG) immediately before EVERY `gcm().encrypt()` call. The IV value MUST NOT be cached, hardcoded, reused across keystores, or derived deterministically from the password. Two keystores that share the same `iv` field with the same `key` (i.e., the same password + same salt) are catastrophically broken.
>
> IV reuse in AES-GCM destroys BOTH guarantees the cipher provides:
>
> 1. **Confidentiality is broken.** AES-GCM is a stream cipher built on AES-CTR mode. The IV (combined with a counter) is fed through AES to produce a keystream, and the keystream is XORed with the plaintext to produce the ciphertext. If two plaintexts P1 and P2 are encrypted with the same key+IV, they produce ciphertexts C1 = P1 ⊕ KS and C2 = P2 ⊕ KS using the *same* keystream KS. An attacker computes `C1 ⊕ C2 = P1 ⊕ P2`, which reveals the XOR of the two plaintexts. For low-entropy or related plaintexts (e.g., two private keys for the same user), this XOR is often enough to recover both.
> 2. **Authentication is broken.** AES-GCM's authentication tag is computed via GHASH, a polynomial hash whose authentication key H is derived from the cipher key. When an IV is reused, an attacker who has observed two ciphertexts under the same key+IV can solve for H — the authentication key — and from then on forge authentication tags for ARBITRARY messages under that key. This is a total break: not just "the attacker learns something," but "the attacker can produce valid-looking keystore files that decrypt to private keys of their choice."
>
> A single IV reuse is one too many. There is no "small leak" version of this failure mode.
>
> See also: ADR-004 §Consequences (plan 03-03) for the full IV reuse analysis and the cross-reference back to this NORMATIVE rule.

The practical implication: the IV variable in code MUST be the direct return value of `randomBytes(12)` called immediately before each `gcm(...).encrypt(...)` invocation. Do not pull the IV from a long-lived `crypto.randomBytes()` buffer that was generated at startup. Do not derive the IV from `Date.now()` or a counter. Do not pass the same `iv` variable into two encryptions in a single function — generate two.

---

## Error Handling: Two-Tier Model

| Error class            | `.code`                    | User-facing message            | Internal message                                          |
| ---------------------- | -------------------------- | ------------------------------ | --------------------------------------------------------- |
| `KeystoreDecryptError` | `'KEYSTORE_DECRYPT_FAILED'` | `'Decryption failed'`           | `'AES-GCM auth tag mismatch or wrong password'`           |
| `KeystoreFormatError`  | `'KEYSTORE_FORMAT_INVALID'` | `'Invalid keystore file'`       | `'Missing field: {field}; got fields: {keys.join(", ")}'` |
| `KeystoreVersionError` | `'KEYSTORE_VERSION_UNSUPPORTED'` | `'Unsupported keystore version'` | `'Got version: {version}; supported: [1]'`              |

> **NORMATIVE:** Wrong password and ciphertext tampering MUST produce the same user-facing error message (`'Decryption failed'`). The user-facing message MUST NOT distinguish between "wrong password" and "tampered file," because doing so creates an oracle: an attacker who can submit candidate decryptions learns whether the file structure is intact, which leaks information about the encryption setup.
>
> The internal message MAY include the abstract failure cause (`'auth tag mismatch'`) but MUST NOT include: ciphertext bytes, plaintext fragments, the password (or any prefix/length thereof), the derived AES key, or the salt. Logging the internal message to a debug channel is acceptable; surfacing it in CLI stderr is NOT.

This follows OWASP's Error Handling Cheat Sheet guidance on avoiding information leakage through error messages. The same pattern is established in Phase 2 (`crypto-primitives` spec, two-tier error model). Wrong-password and tampered-file are both legitimate "decryption failed" cases from the user's perspective; the library MUST NOT help an attacker distinguish them.

---

## Common Pitfalls

### 1. Unsplit `gcm().encrypt()` output

**Symptom:** Every decryption attempt fails with an auth-tag-mismatch error, even with the correct password. The `ciphertext` field in the keystore JSON is exactly 16 bytes longer than the plaintext private key (so 48 bytes / 96 hex chars instead of 32 bytes / 64 hex chars for a secp256k1 private key). The `authTag` field is empty, all-zero, or 16 bytes of random data unrelated to the actual GCM tag.

**Fix:** Split the `encrypted` return value of `gcm(key, iv).encrypt(plaintext)` BEFORE storing. `ciphertext = encrypted.slice(0, encrypted.length - 16)` (or equivalently `encrypted.subarray(0, -16)`), and `authTag = encrypted.slice(-16)`. Never store the unsplit value in the `ciphertext` field.

### 2. IV reuse across encryptions

**Symptom:** Two `.keystore.json` files produced by the library (potentially for different private keys, potentially for the same private key with different passwords) have the same `iv` field. Confirmed by `jq '.iv' file1.keystore.json file2.keystore.json | sort -u | wc -l` returning `1`.

**Fix:** Always call `randomBytes(12)` immediately before each `gcm(key, iv).encrypt(plaintext)` call. The IV variable MUST be the direct return value of that call, never assigned from a cache, a closure, a constant, or a previous encryption. The unit test in HDWL-07 includes a sentinel: encrypt the same key twice in the same test and assert `keystore1.iv !== keystore2.iv`.

### 3. Decryption reassembly order

**Symptom:** Decryption throws an auth-tag-mismatch error even though encryption + decryption use the same password, salt, and IV — i.e., the bug is in plumbing, not in cryptography. Debugging shows that the `combined` buffer being passed to `gcm().decrypt()` has the auth tag prepended (first 16 bytes) instead of appended.

**Fix:** Reassemble as `ciphertext || authTag` (ciphertext bytes first, then the 16 tag bytes). The `Uint8Array` construction is: `combined.set(ciphertext, 0); combined.set(authTag, ciphertext.length);`. This must mirror the order produced by `gcm().encrypt()`, which appends the tag after the ciphertext.

### 4. scrypt import path missing `.js`

**Symptom:** Node throws `ERR_MODULE_NOT_FOUND` or `Cannot find module '@noble/hashes/scrypt'` when running the keystore code. The build step (`tsup`) may succeed, but runtime fails.

**Fix:** Import as `import { scrypt } from '@noble/hashes/scrypt.js';` — the `.js` extension is required in `@noble/hashes` v2 because the package ships native ESM with explicit file paths. The TypeScript source uses `.js` even though the file on disk is `.ts`; TypeScript with `"moduleResolution": "bundler"` or `"nodenext"` accepts this. The same convention applies to `@noble/ciphers/aes` and `@noble/ciphers/utils` — verify by running the keystore code under `node --experimental-vm-modules` (or your test runner of choice) at least once before considering the integration done.

### 5. Storing the password or derived key alongside the keystore

**Symptom:** The application code (CLI, test harness, or upstream consumer) writes the password, the scrypt-derived AES key, or the cleartext private key to a log file, a temp file, an in-memory cache that survives the function call, or a process-environment variable that descendant processes can read.

**Fix:** The password is a function argument; pass it directly to `scrypt()` and let it go out of scope. The derived AES key is a local variable inside `decryptKeystore()`; do not return it, do not stash it on `this`, do not pass it across an async boundary that survives the caller. The cleartext private key should be returned wrapped in the `PrivateKey` branded type from `@thyfus-labs/crypto-utils` (which has a `toJSON`/`toString` that emits `[REDACTED]`), so accidental logging of the return value produces `[REDACTED]` instead of the hex.

---

## Cross-References

- ADR-004 (plan 03-03): full quantitative comparison of AES-256-GCM + scrypt vs alternatives (ChaCha20-Poly1305, argon2id, PBKDF2). Documents the deviation from CLAUDE.md's PBKDF2 default. Includes the IV reuse pitfall in its Consequences section as a cross-reference back to this spec's IV Freshness section.
- HDWL-06 (CLI spec, this plan): `hd-wallet sign --keystore <path> --password <password>` is the primary consumer of this format.
- HDWL-07 (TDD spec, plan 03-03): ground-truth vectors for round-trip encrypt/decrypt and the IV-reuse sentinel test.
- HDWL-11 (consumer docs, plan 03-03): "How to create and use a keystore" walkthrough for downstream library users.
