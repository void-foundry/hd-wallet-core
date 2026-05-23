# Consumer Guide — hd-wallet-core

**Artifact:** HDWL-09 (HDWL-11 cross-reference: integration with Phase 5 smart-wallet)
**Phase:** 3 — hd-wallet-core
**Plan:** 03-03

---

## Getting Started

In 5 minutes, you will generate a wallet, derive an Ethereum address, encrypt the key at rest, and export a watch-only xpub. This guide shows every export with error handling.

**Complete working example** — copy this first, then read the explanation below:

```typescript
import {
  generateMnemonic,
  mnemonicToSeed,
  deriveKey,
  encryptKeystore,
  decryptKeystore,
  exportXpub,
  InvalidMnemonicError,
  InvalidKeystoreError,
  InvalidDerivationPathError,
} from 'hd-wallet-core';

try {
  // 1. Generate a fresh 12-word BIP-39 mnemonic (128 bits of CSPRNG entropy)
  const mnemonic = generateMnemonic(12);

  // 2. Convert mnemonic to 64-byte seed (PBKDF2-HMAC-SHA512, 2048 rounds)
  const seed = mnemonicToSeed(mnemonic);

  // 3. Derive the first Ethereum address (BIP-44 path m/44'/60'/0'/0/0)
  const { privateKey, address, path } = deriveKey(seed, { index: 0 });
  console.log('First address:', address.toString()); // 0x...

  // 4. Encrypt the private key at rest (scrypt + AES-256-GCM, see HDWL-04)
  const keystore = encryptKeystore(privateKey, 'correct horse battery staple');

  // 5. Recover the private key when needed
  const recovered = decryptKeystore(keystore, 'correct horse battery staple');
  // recovered is a PrivateKey — its toJSON() is '[REDACTED]'

  // 6. Export a watch-only xpub at the account level for downstream consumers
  const xpub = exportXpub(seed, { account: 0 });
  console.log('Account xpub:', xpub); // xpub6...

} catch (err) {
  if (err instanceof InvalidMnemonicError) {
    // BIP-39 checksum failed or word not in wordlist
    console.error('Mnemonic invalid:', err.message);
  } else if (err instanceof InvalidKeystoreError) {
    // err.message === 'Decryption failed' (OWASP-safe; same for wrong password
    // and tampered ciphertext)
  } else if (err instanceof InvalidDerivationPathError) {
    // Malformed BIP-32 path
    console.error('Path invalid:', err.message);
  }
}
```

> **WARNING — Output of this snippet contains private key material.** The `mnemonic`, the `seed`, the `privateKey`, and the recovered `decryptKeystore` result are all bearer credentials. Anyone who reads them controls the funds derived from them. Do NOT pipe the output of this script to a file. Do NOT leave the terminal scrollback unwiped. Run the script in a full-screen terminal session, clear the terminal (`clear && printf '\033[3J'`), and close the session when done.

---

## Use Case 1: Generate a Wallet

```typescript
import { generateMnemonic, mnemonicToSeed, deriveKey } from 'hd-wallet-core';

try {
  // 12 words = 128 bits of entropy; 24 words = 256 bits
  const mnemonic = generateMnemonic(12);

  // Optional BIP-39 passphrase ("25th word") — mixes into PBKDF2 salt
  const seed = mnemonicToSeed(mnemonic, /* passphrase? */ '');

  // The root HDKey at depth 0
  const root = deriveKey(seed, { path: 'm' });
  console.log('Root depth:', root.depth); // 0
} catch (err) {
  // generateMnemonic throws only if the wordlist import fails — handled internally
  // mnemonicToSeed and deriveKey throw InvalidMnemonicError / InvalidDerivationPathError
  console.error(err);
}
```

**Error handling:**

| Error                          | Cause                                                                    |
|--------------------------------|--------------------------------------------------------------------------|
| `InvalidMnemonicError`         | Mnemonic word not in English wordlist, or BIP-39 checksum mismatch       |
| `InvalidDerivationPathError`   | Path string is not a valid BIP-32 path (e.g., `m/44/60` instead of `m/44'/60'`) |

**Pitfall:** The `@scure/bip39` v2 wordlist is NOT auto-imported. `hd-wallet-core`'s `generateMnemonic` hard-binds the English wordlist for you, so library consumers never see this. If you bypass `hd-wallet-core` and call `@scure/bip39` directly, you must `import { wordlist } from '@scure/bip39/wordlists/english.js'` (the `.js` extension is required in ESM module resolution). See ADR-005.

---

## Use Case 2: Derive an Ethereum Address

```typescript
import { deriveKey } from 'hd-wallet-core';

const seed = /* 64-byte Uint8Array from mnemonicToSeed */ new Uint8Array(64);

// Shorthand — expands to BIP-44 path m/44'/60'/0'/0/0
const { privateKey, address, path, index } = deriveKey(seed, { index: 0 });
// path: "m/44'/60'/0'/0/0"
// index: 0
// address: EIP-55 checksummed (0x5aAeb6...)

// Custom account
const { address: secondAccountFirstAddr } = deriveKey(seed, {
  account: 1,
  index: 0,
}); // path: m/44'/60'/1'/0/0

// Full custom path (advanced — bypasses --index expansion)
const { address: ledgerLiveLegacyAddr } = deriveKey(seed, {
  path: "m/44'/60'/0'/0",
}); // 4-level path, no address_index — Ledger Live legacy format
```

> **`--index` expansion contract:** `deriveKey(seed, { index: N })` is shorthand for `deriveKey(seed, { path: "m/44'/60'/0'/0/N" })`. The expansion is normatively defined in `specs/03-bip32-44-spec.md` §`--index` Shorthand Expansion and in the CLI spec `specs/06-cli-spec.md` §`hd-wallet derive`. The same shorthand applies to the CLI: `hd-wallet derive --index 5` produces the address at `m/44'/60'/0'/0/5`.

**Error handling:**

| Error                          | Cause                                                                    |
|--------------------------------|--------------------------------------------------------------------------|
| `InvalidDerivationPathError`   | `path` is not a valid BIP-32 path string                                  |
| `RangeError`                   | `index` or `account` is negative or `>= 2^31`                            |

**Pitfall:** The `privateKey` returned from `deriveKey` is a `PrivateKey` branded type from `@thyfus-labs/crypto-utils`. Its `toJSON()` returns `[REDACTED]`. To access the raw 32-byte hex (e.g., for an external signing tool), call `privateKey.unwrap()` — this is the only place a leak can occur and is auditable via grep. See the security contracts in `specs/01-prd.md` §Security Guarantee.

---

## Use Case 3: Encrypt a Private Key (Keystore)

```typescript
import { encryptKeystore, decryptKeystore, InvalidKeystoreError } from 'hd-wallet-core';
import { writeFileSync, readFileSync } from 'node:fs';

const pk = /* PrivateKey from deriveKey */;
const password = 'correct horse battery staple';

try {
  // 1. Encrypt — derives a 256-bit AES key via scrypt (N=2^14, r=8, p=1),
  //    encrypts the private key with AES-256-GCM, returns the keystore JSON object
  const keystore = encryptKeystore(pk, password);
  // keystore is { version: 1, kdf: 'scrypt', salt: '0x...', iv: '0x...',
  //   authTag: '0x...', ciphertext: '0x...' }

  // 2. Write to disk with the .keystore.json extension
  writeFileSync('./wallet.keystore.json', JSON.stringify(keystore, null, 2));

  // 3. Read back and decrypt
  const onDisk = JSON.parse(readFileSync('./wallet.keystore.json', 'utf8'));
  const recovered = decryptKeystore(onDisk, password);
  // recovered is a PrivateKey — its toJSON() is '[REDACTED]'

} catch (err) {
  if (err instanceof InvalidKeystoreError) {
    // err.code is one of:
    //   'KEYSTORE_DECRYPT_FAILED'      — wrong password OR tampered ciphertext
    //   'KEYSTORE_FORMAT_INVALID'      — JSON missing required fields
    //   'KEYSTORE_VERSION_UNSUPPORTED' — version field is not 1
    // err.message is OWASP-safe — never contains the password, ciphertext, or
    // any input value
  }
}
```

> **NORMATIVE — IV freshness.** Each call to `encryptKeystore` generates a fresh 12-byte IV from CSPRNG. Reusing the same IV with the same key destroys both confidentiality AND authentication (see ADR-004 §IV reuse pitfall). `hd-wallet-core` enforces this internally — you cannot pass an IV to `encryptKeystore`. The TDD spec (HDWL-07 §Section 5) includes a sentinel test that two keystores of the same private key with the same password have different IV and salt values.

**Reference:** Full keystore format spec — `specs/04-keystore-spec.md` (HDWL-04). The format is `{ version: 1, kdf: "scrypt", salt: "0x...", iv: "0x...", authTag: "0x...", ciphertext: "0x..." }`, all `0x`-prefixed lowercase hex. The file extension MUST be `.keystore.json`.

---

## Use Case 4: Decrypt a Private Key

```typescript
import { decryptKeystore, InvalidKeystoreError } from 'hd-wallet-core';
import { readFileSync } from 'node:fs';

const keystore = JSON.parse(readFileSync('./wallet.keystore.json', 'utf8'));

try {
  const pk = decryptKeystore(keystore, process.env.WALLET_PASSWORD!);
  // pk is a PrivateKey — use pk.unwrap() if you need the raw hex for an external tool
} catch (err) {
  if (err instanceof InvalidKeystoreError && err.code === 'KEYSTORE_DECRYPT_FAILED') {
    // Wrong password OR tampered ciphertext — the library does NOT distinguish
    // (per the two-tier error model — see specs/04-keystore-spec.md §Error Handling)
    console.error('Could not decrypt. Check password.');
  }
}
```

> **Two-tier error model:** `decryptKeystore` throws the same `InvalidKeystoreError` with `code === 'KEYSTORE_DECRYPT_FAILED'` and `message === 'Decryption failed'` for both wrong-password and tampered-ciphertext cases. This is a deliberate security decision — distinguishing them creates an oracle that leaks information to an attacker who can submit candidate decryptions. The `code` field is for programmatic handling; the `message` is the user-facing string. See `specs/04-keystore-spec.md` §Error Handling for the full model.

---

## Use Case 5: Build a Watch-Only Wallet (xpub)

A watch-only wallet monitors balances and incoming transactions for an entire account tree **without ever holding a private key**. The owner of the seed exports an account-level xpub; the watcher reconstructs an `HDKey` from the xpub and derives non-hardened child addresses.

```typescript
import { mnemonicToSeed, exportXpub, deriveAddressFromXpub } from 'hd-wallet-core';

// 1. Owner side (signing device) — export the account xpub at m/44'/60'/0'
const seed = mnemonicToSeed(ownerMnemonic);
const xpub = exportXpub(seed, { account: 0 });
// xpub is a string starting with 'xpub6...' (or 'tpub' for testnet)

// 2. Hand off the xpub string to the watcher (e.g., a dashboard server)
//    The watcher never sees the mnemonic, seed, or any private key

// 3. Watcher side — reconstruct HDKey from xpub, derive addresses
//    NOTE: relative paths (m/0/N) only — hardened derivation requires private key
const addresses: string[] = [];
for (let i = 0; i < 20; i++) {
  const addr = deriveAddressFromXpub(xpub, `m/0/${i}`);
  addresses.push(addr.toString());
}
// addresses[0] is the same as deriveKey(seed, { index: 0 }).address
```

### Account Discovery (BIP-44 gap-limit, per D-16)

> **BIP-44 Gap Limit — non-normative consumer pattern:** When scanning a watch-only wallet for the user's used addresses, the convention is the **20-address gap limit**: derive addresses sequentially (`m/0/0`, `m/0/1`, ..., `m/0/N`), check each for activity (any inbound or outbound transaction), and stop when you find 20 consecutive UNUSED addresses. The 20th-and-beyond addresses are presumed unused and not part of the wallet's active surface. The gap limit is a consumer-side convention, not a property of `hd-wallet-core` (the xpub itself can derive `m/0/0` through `m/0/2^31 - 1` infinitely — the library does not enforce a stopping condition).

```typescript
import { deriveAddressFromXpub } from 'hd-wallet-core';

async function discoverAddresses(
  xpub: string,
  isUsed: (address: string) => Promise<boolean>, // user-supplied chain query
): Promise<string[]> {
  const discovered: string[] = [];
  let consecutiveUnused = 0;
  let i = 0;
  while (consecutiveUnused < 20) {
    const addr = deriveAddressFromXpub(xpub, `m/0/${i}`).toString();
    if (await isUsed(addr)) {
      discovered.push(addr);
      consecutiveUnused = 0;
    } else {
      consecutiveUnused += 1;
    }
    i += 1;
  }
  return discovered;
}
```

The `isUsed` callback is the consumer's responsibility (typically a `tx-indexer` query, an Etherscan API call, or a `viem.getTransactionCount` check). The gap-limit value of 20 is the de-facto standard adopted by every major Ethereum wallet (MetaMask, Trust Wallet, Ledger Live); higher values waste scan time, lower values risk missing addresses the user generated and skipped.

**Reference:** `specs/05-xpub-spec.md` (HDWL-05) — the normative xpub format and the hardened-derivation-from-xpub limitation. Per D-16, the gap-limit algorithm lives here in the consumer docs, not in the xpub spec — it is a consumer pattern, not a library primitive.

---

## Use Case 6: Sign a Message (via CLI)

The library-level signing path routes through `@thyfus-labs/crypto-utils.signMessage`. For most consumers, the CLI is the recommended interface — it handles keystore loading and key derivation in a single command:

```sh
hd-wallet sign \
  --message "Hello, Ethereum" \
  --keystore ./wallet.keystore.json \
  --password "$WALLET_PASSWORD" \
  --index 0
```

Output (JSON to stdout — pipeable through `jq`):

```json
{
  "message": "Hello, Ethereum",
  "path": "m/44'/60'/0'/0/0",
  "signer": "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
  "signature": { "r": "0x...", "s": "0x...", "v": 1 },
  "compactSignature": "0x...(65-byte hex)"
}
```

For library usage (programmatic signing in a Node.js application):

```typescript
import { decryptKeystore, deriveKey, mnemonicToSeed } from 'hd-wallet-core';
import { signMessage, toCompactSignature, recoverAddress } from '@thyfus-labs/crypto-utils';

const pk = decryptKeystore(keystore, password); // PrivateKey
// If the keystore stores a mnemonic instead of a child private key, mnemonicToSeed + deriveKey first
const sig = signMessage('Hello, Ethereum', pk);
const compact = toCompactSignature(sig);

// Verification — recover the signer address and compare
const signer = recoverAddress('Hello, Ethereum', sig);
// signer must equal the address corresponding to pk
```

> **NORMATIVE — Never accept a raw private key as a CLI flag.** The CLI's `hd-wallet sign` command rejects `--private-key`. Private keys exposed in shell history (`~/.zsh_history`), in process listings (`ps aux`), or in terminal scrollback are permanently compromised. The keystore + password workflow is the only signing path. See `specs/06-cli-spec.md` §Security Design (D-06) for the full rationale.

**Reference:** `specs/06-cli-spec.md` (HDWL-06) — full CLI grammar, exit codes, error JSON shape. `@thyfus-labs/crypto-utils` UTILS-05 — the `signMessage` / `recoverAddress` primitives.

---

## Integration: Phase 5 smart-wallet (HDWL-11)

`hd-wallet-core` is consumed by the Phase 5 `smart-wallet` (ERC-4337 smart contract + NestJS bundler) as the **EOA key source** for the smart account owner. The integration pattern is:

```typescript
// Phase 5 smart-wallet bundler — pseudocode
import { decryptKeystore, deriveKey } from 'hd-wallet-core';
import { signMessage } from '@thyfus-labs/crypto-utils';

// 1. Bundler service starts with a keystore-encrypted owner key
const ownerKey = decryptKeystore(loadedKeystore, process.env.OWNER_PASSWORD!);
// Or: derive from a seed at m/44'/60'/0'/0/0
const { privateKey: ownerKey } = deriveKey(seed, { index: 0 });

// 2. The smart account address is computed from the owner address
//    (the smart account contract uses CREATE2 with the owner as the salt input)
//    Smart account address is deterministic from ownerKey.address.

// 3. UserOperation signing — the bundler signs the userOpHash with the owner key
const userOpSignature = signMessage(userOpHash, ownerKey);
// signature is then attached to the UserOperation and sent to the EntryPoint
```

**The shared contract:**

- **`Address`, `PrivateKey`, `HexString`** branded types from `@thyfus-labs/crypto-utils` are re-exported by `hd-wallet-core`. The Phase 5 bundler imports them from `@thyfus-labs/crypto-utils` directly (single source of truth — see Phase 2 D-05). This means a `PrivateKey` produced by `hd-wallet-core.deriveKey` is structurally identical to one consumed by `@thyfus-labs/crypto-utils.signMessage` — no conversion needed.
- **Derivation path:** Phase 5 uses `m/44'/60'/0'/0/0` (the default index 0) as the smart account owner key. If the smart account supports multiple owners (e.g., social recovery), additional indices follow the BIP-44 convention.
- **xpub for monitoring:** the smart account's owner xpub can be exported via `hd-wallet-core.exportXpub` and given to `tx-indexer` (Phase 4) for watch-only monitoring of UserOperation outcomes. The bundler signs; the indexer watches; the private key never leaves the bundler's memory.

The xpub for the smart-wallet owner uses the same `m/44'/60'/0'` account-level path as a regular EOA. The smart account address itself is NOT in the xpub (it is a CREATE2 address derived from the EntryPoint factory's `getSenderAddress` call) — but the owner EOA address is, and that is what monitors and recovery flows need.

**Reference:** Phase 5 planning artifacts (when published — `.planning/phases/05-smart-wallet/`) will reference this integration pattern. The library boundary is stable: `hd-wallet-core` exposes `deriveKey`, `decryptKeystore`, `exportXpub`; Phase 5 consumes them.

---

## Common Pitfalls

### 1. Wordlist explicit import (v2)

**Symptom:** `TypeError: Cannot read properties of undefined (reading 'length')` thrown from inside `@scure/bip39` when calling `generateMnemonic` directly without a wordlist argument.

**Fix:** `hd-wallet-core`'s `generateMnemonic` hard-binds the English wordlist for you — library consumers do not hit this. If you bypass `hd-wallet-core` (e.g., in a test fixture, or to use a non-English wordlist), import the wordlist explicitly: `import { wordlist } from '@scure/bip39/wordlists/english.js'`. The `.js` extension is mandatory in v2 ESM module resolution. See ADR-005 §API changes affecting executors.

### 2. Passphrase not in backup

**Symptom:** A user generates a wallet with `mnemonicToSeed(mnemonic, "my-secret-passphrase")`, writes down the 12 words, sends funds to a derived address, later restores the wallet without the passphrase (because the passphrase was never written down) and finds an empty wallet at the derived addresses.

**Fix:** The BIP-39 passphrase ("25th word") is a second factor that is NOT recoverable from the mnemonic backup alone. If you use a passphrase, store it separately from the words — paper for the mnemonic, password manager for the passphrase (or vice versa). The mnemonic and the passphrase MUST require two compromises to break the wallet. The `hd-wallet generate --passphrase` CLI flag emits a stderr warning that repeats this guidance (see HDWL-06).

### 3. Reusing keystore IV (catastrophic)

**Symptom:** Two `.keystore.json` files produced by external code (NOT `hd-wallet-core`) have the same `iv` field — observable via `jq '.iv' file1.keystore.json file2.keystore.json | sort -u | wc -l` returning `1`.

**Fix:** `hd-wallet-core.encryptKeystore` generates a fresh IV from `randomBytes(12)` on every call — you cannot pass an IV to it. The pitfall applies only if you encrypt a private key with `@noble/ciphers` directly. If you do, call `randomBytes(12)` immediately before each `gcm(key, iv).encrypt()` invocation — never assign the IV from a cache, a constant, a previous encryption, or a deterministic source. IV reuse in AES-GCM destroys both confidentiality AND authentication (see ADR-004 §Consequences §IV Reuse for the full attack).

### 4. Hardened path from xpub

**Symptom:** Calling `deriveAddressFromXpub(xpub, "m/0'/0")` (apostrophe = hardened) throws an error like `Cannot derive hardened key without private key`. The downstream Ethereum address does not match what the signing device produces.

**Fix:** Only derive non-hardened children from an xpub — paths containing only numeric segments without apostrophes (`m/0/0`, `m/0/1`, `m/1/0`). Hardened derivation requires the parent private key by construction (the HMAC-SHA512 input includes the private key). If you need addresses under a different hardened account, export a separate xpub for that account from the signing device. See `specs/05-xpub-spec.md` §Hardened Derivation Limitation.

### 5. `versions` parameter omitted (v2 breaking change)

**Symptom:** Code that worked on `@scure/bip32` v1 throws `TypeError: Cannot read properties of undefined (reading 'private')` after the v2 upgrade.

**Fix:** `HDKey.fromMasterSeed(seed, versions)` requires the `versions` argument in v2 — there is no default. `hd-wallet-core` defines `MAINNET_VERSIONS` and `TESTNET_VERSIONS` constants internally; library consumers never construct an `HDKey` directly. If you bypass `hd-wallet-core` and call `@scure/bip32` directly, pass `{ private: 0x0488ade4, public: 0x0488b21e }` for mainnet. See ADR-005 §API changes affecting executors and `specs/03-bip32-44-spec.md` §Master Key Generation.

### 6. JSON.stringify exposes wallet object — but PrivateKey survives the brand

**Symptom:** A developer logs `console.log(JSON.stringify(wallet))` and expects to see the raw private key. They see `[REDACTED]` instead and think the log line is "broken."

**Fix:** This is the intended behavior. The `PrivateKey` branded type's `toJSON()` returns `[REDACTED]` — `JSON.stringify` of any object containing a `PrivateKey` (directly, via spread, via `Object.assign`, or deeply nested) produces a `[REDACTED]` string in place of the hex. The contract is enforced by the test in HDWL-07 §Section 4 (`expect(json).not.toMatch(/[0-9a-f]{64}/i)`). To access the raw hex for an external signing tool, call `pk.unwrap()` — this is the only place a leak can occur and is auditable via grep.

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

`hd-wallet-core` is built with `exactOptionalPropertyTypes: true`. Consumers must also enable strict mode for the branded `PrivateKey` / `Address` / `HexString` types to provide full compile-time protection. Without strict mode, the brands can be bypassed via unsafe casts.

`moduleResolution: "bundler"` (or `"nodenext"`) is required because `hd-wallet-core` transitively depends on the ESM-only `@noble`/`@scure` v2 suite. The tsup-bundled CJS output works without strict mode-resolution settings; the ESM output requires modern resolution. See ADR-005 §ESM-only distribution.

---

## Cross-References

- `specs/01-prd.md` (HDWL-01) — full library API (Exports Table) and Security Guarantee
- `specs/02-bip39-spec.md` (HDWL-02) — BIP-39 normative contract
- `specs/03-bip32-44-spec.md` (HDWL-03) — BIP-32/44 normative contract, `--index` expansion rule
- `specs/04-keystore-spec.md` (HDWL-04) — keystore JSON format, IV freshness, two-tier error model
- `specs/05-xpub-spec.md` (HDWL-05) — xpub Base58Check format, watch-only derivation
- `specs/06-cli-spec.md` (HDWL-06) — CLI grammar for `hd-wallet generate | derive | sign | export-xpub`
- `specs/07-tdd-spec.md` (HDWL-07) — ground-truth vectors and the JSON safety test
- `specs/08-adr-003-scure.md` — library choice rationale
- `specs/09-adr-004-aes-gcm.md` — AES-256-GCM + scrypt rationale and IV reuse pitfall
- `specs/10-adr-005-curves-v2.md` — `noble`/`scure` v2 ecosystem upgrade
- `specs/12-how-it-works.md` (HDWL-10) — narrative walkthrough with Mermaid derivation tree
