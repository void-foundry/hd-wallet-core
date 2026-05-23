# How It Works — hd-wallet-core

**Artifact:** HDWL-10 (HDWL-11 cross-reference: Phase 5 smart-wallet integration)
**Phase:** 3 — hd-wallet-core
**Plan:** 03-03

---

## The Complete Key Derivation Chain

Every Ethereum software wallet — MetaMask, Phantom, Trust Wallet, Ledger Live, Trezor Suite — runs the same five-stage pipeline behind the scenes. A user types 12 words on one wallet, types the same 12 words on another, and sees the same Ethereum addresses. This works because the entire chain — from 128 bits of random entropy to an EIP-55-checksummed `0x...` address — is pinned by interoperable standards (BIP-39, BIP-32, BIP-44). `hd-wallet-core` is a TypeScript implementation of those standards, built on the audited `@scure/bip39` + `@scure/bip32` libraries (see ADR-003), with an at-rest keystore format (HDWL-04), a watch-only xpub export (HDWL-05), and a CLI (HDWL-06) layered on top. This document walks through the chain end-to-end with the canonical diagram, then explains why each step is shaped the way it is.

---

## BIP-32 Derivation Tree (D-20)

```mermaid
flowchart TD
    A["Entropy<br/>128 bits (CSPRNG via WebCrypto)"]
    B["Mnemonic<br/>12 words (BIP-39, English wordlist)"]
    C["Seed<br/>64 bytes<br/>(PBKDF2-HMAC-SHA512, 2048 rounds)"]
    D["Master HDKey<br/>m — privateKey + chainCode<br/>(HMAC-SHA512 of seed)"]
    E["Account-level HDKey<br/>m/44'/60'/0'<br/>(hardened × 3)"]
    F0["Address 0<br/>m/44'/60'/0'/0/0<br/>(non-hardened)"]
    F1["Address 1<br/>m/44'/60'/0'/0/1"]
    FN["Address N<br/>m/44'/60'/0'/0/N"]
    G["Account xpub<br/>(exported for watch-only)"]
    H0["Watcher-derived Address 0<br/>(from xpub — no private key)"]
    H1["Watcher-derived Address 1"]
    K["Encrypted Keystore<br/>.keystore.json<br/>(scrypt + AES-256-GCM)"]

    A -- "entropyToMnemonic + checksum" --> B
    B -- "mnemonicToSeedSync (PBKDF2)" --> C
    C -- "HDKey.fromMasterSeed" --> D
    D -- "derive m/44'/60'/0'" --> E
    E -- "derive 0/0 (change=0, index=0)" --> F0
    E -- "derive 0/1" --> F1
    E -- "derive 0/N" --> FN
    E -- "publicExtendedKey getter" --> G
    G -- "non-hardened derive m/0/0" --> H0
    G -- "non-hardened derive m/0/1" --> H1
    F0 -- "encryptKeystore(privateKey, password)" --> K
    K -- "decryptKeystore(keystore, password)" --> F0
```

**Caption:** Hardened derivation (apostrophe in the path, e.g., `60'`) requires the parent private key and produces a security boundary — child key leaks cannot propagate upward past a hardened node. Non-hardened derivation (no apostrophe) can be performed from the public xpub alone, which is exactly the property that enables watch-only wallets (right-hand branch). The keystore (bottom-right) is the at-rest storage format: it encrypts a single derived private key under a password-stretched AES-256-GCM key.

---

## Step-by-Step Walkthrough

### Step 1 — Entropy Generation

The chain starts with 128 bits (or 256 bits for 24-word mnemonics) of randomness from a cryptographically secure pseudorandom number generator. In Node.js and the browser, this is `crypto.getRandomValues` (WebCrypto API) — the same primitive that backs HTTPS session keys and JWT signing. `@scure/bip39.generateMnemonic` (the implementation `hd-wallet-core` delegates to — see ADR-003) calls `getRandomValues` directly; there is no `Math.random()` anywhere in the path.

The 128 bits are converted to 12 words by:
1. Computing a 4-bit checksum: the first 4 bits of `SHA-256(entropy)`.
2. Concatenating `entropy || checksum` to produce 132 bits.
3. Splitting the 132 bits into 12 groups of 11 bits each.
4. Looking up each 11-bit group in the BIP-39 English wordlist (2048 words, indices 0–2047).

The checksum is the safety net for typos — if the user mistypes one word, the recomputed checksum will not match, and `validateMnemonic` rejects the mnemonic before it derives any seed. Without the checksum, a typo would silently send funds to a permanently unreachable address.

**Reference:** `specs/02-bip39-spec.md` (HDWL-02) §Entropy to Mnemonic Pipeline.

### Step 2 — Seed Derivation

The mnemonic phrase is converted to a 64-byte (512-bit) seed via PBKDF2-HMAC-SHA512:

| Parameter   | Value                                                                  |
|-------------|------------------------------------------------------------------------|
| Password    | The mnemonic phrase (UTF-8 bytes, NFKD normalized)                     |
| Salt        | The literal string `"mnemonic"` concatenated with the optional passphrase (UTF-8 bytes, NFKD normalized) |
| Iterations  | `2048`                                                                  |
| Hash        | `HMAC-SHA512`                                                           |
| Output size | `64` bytes                                                              |

The passphrase (the "25th word" — see HDWL-02 §Passphrase as the 25th Word) is an OPTIONAL second factor. Empty passphrase produces one seed; a non-empty passphrase produces a completely different seed. The same mnemonic with two different passphrases yields two completely different wallets — this is the BIP-39 "plausible deniability" mechanism, where a user can hand over the 12 words under coercion and the attacker derives the wrong (empty-passphrase) wallet.

The 64-byte seed is the input to BIP-32. From this point forward, the mnemonic and the passphrase are no longer needed for derivation — the seed is the cryptographic root.

**Reference:** `specs/02-bip39-spec.md` §Step 4 — Seed Derivation (PBKDF2-HMAC-SHA512).

### Step 3 — Master Key

The 64-byte seed is fed into `HMAC-SHA512(key="Bitcoin seed", data=seed)`. The 64-byte output is split:

| Slice         | 32 bytes               | Purpose                                                      |
|---------------|------------------------|--------------------------------------------------------------|
| Left half     | `masterPrivateKey`     | The root private key of the entire HD tree                   |
| Right half    | `masterChainCode`      | The "tweak" passed into every child derivation (SENSITIVE)   |

The HMAC key is the literal byte string `"Bitcoin seed"` — yes, even for Ethereum. BIP-32 is a Bitcoin standard reused by Ethereum verbatim, including the magic string.

`HDKey.fromMasterSeed(seed, MAINNET_VERSIONS)` from `@scure/bip32` performs this step. The `MAINNET_VERSIONS` parameter is **required** in v2 (see ADR-005 §API changes — there is no default); it encodes the network discriminator (`0x0488ADE4` for mainnet xprv, `0x0488B21E` for mainnet xpub). The version bytes do NOT affect the underlying key material — they only affect the Base58Check serialization prefix when the key is exported as `xprv` / `xpub`. Using testnet version bytes with the same seed produces the same Ethereum addresses; the prefix just changes from `xpub` to `tpub`.

**Reference:** `specs/03-bip32-44-spec.md` (HDWL-03) §Master Key Generation.

### Step 4 — Path Derivation

The BIP-44 path `m/44'/60'/0'/0/N` is derived step-by-step from the master key:

| Step | Path                  | Hardened? | What it does                                                                          |
|------|-----------------------|-----------|---------------------------------------------------------------------------------------|
| 4a   | `m → m/44'`           | Yes       | Purpose level — `44` is BIP-44 (the purpose constant)                                  |
| 4b   | `m/44' → m/44'/60'`   | Yes       | Coin type level — `60` is the SLIP-44 ID for Ethereum                                  |
| 4c   | `m/44'/60' → m/44'/60'/0'` | Yes  | Account level — `0` is the first account (UI "Account 1")                              |
| 4d   | `m/44'/60'/0' → m/44'/60'/0'/0` | No | Change chain level — `0` is the receiving chain (Ethereum does not use `1`)            |
| 4e   | `m/44'/60'/0'/0 → m/44'/60'/0'/0/N` | No | Address index level — `N` is the receiving address index                               |

**Why hardened on the first three levels:** Each hardened derivation step uses the parent's PRIVATE key as input to HMAC-SHA512. This means a leak of a child private key (e.g., the private key for address `m/44'/60'/0'/0/5`) does NOT allow an attacker to walk the tree upward — they would need the parent private key, which the HMAC input does not expose. The hardened boundary at the account level (`m/44'/60'/0'`) is the cross-account firewall: account 0's keys leaking does NOT compromise account 1.

**Why non-hardened on the last two levels:** Non-hardened derivation uses the parent's PUBLIC key as input. This means an xpub (extended public key — public key + chain code) at the account level can derive every receiving address without ever holding a private key. This is the watch-only wallet pattern (Step 5b below).

`HDKey.derive("m/44'/60'/0'/0/0")` from `@scure/bip32` performs all five steps in a single call. The resulting child `HDKey` has `privateKey`, `publicKey`, `chainCode`, `depth: 5`, `index: 0`, and `parentFingerprint` fields.

**Reference:** `specs/03-bip32-44-spec.md` §BIP-44 Derivation Path Convention.

### Step 5 — Ethereum Address

The child `HDKey.privateKey` (32 bytes) is converted to an EIP-55-checksummed Ethereum address by a 4-substep dance:

1. **secp256k1 public key:** Compute the uncompressed public key from the private key — `publicKey = privateKey × G` where `G` is the secp256k1 generator point. The uncompressed key is 64 bytes (32-byte X coordinate + 32-byte Y coordinate, no `04` prefix).
2. **keccak256:** Hash the 64-byte uncompressed public key with keccak256 (NOT SHA-3 — they differ in padding byte; keccak256 is the original pre-standardization algorithm; SHA-3 is the post-NIST-tweak version). Output: 32 bytes.
3. **Last 20 bytes:** Take the rightmost 20 bytes of the keccak256 output. This is the raw Ethereum address.
4. **EIP-55 checksum:** Apply the EIP-55 mixed-case checksum encoding — each hex digit's case is determined by the corresponding bit of `keccak256(lowercase_address)`. Output: a 42-character string starting with `0x`, containing mixed-case hex digits.

> **NORMATIVE — Steps 1–4 route through `@thyfus-labs/crypto-utils`, NOT `@noble/curves` directly (D-03).** `hd-wallet-core` does NOT import `@noble/curves`. The signing and address-derivation primitives live in `@thyfus-labs/crypto-utils`, which is the single source of truth for the secp256k1 + keccak256 + EIP-55 pipeline. `hd-wallet-core.deriveKey` returns the private key and asks `crypto-utils.privateKeyToAddress` for the address — this keeps the cryptographic supply chain centralized in one audited package (see Phase 2 ADR-001 for the `@noble/curves` choice).

The returned `address` is wrapped in the `Address` branded type from `@thyfus-labs/crypto-utils` (an EIP-55-validated, checksum-enforcing brand). The returned `privateKey` is wrapped in the `PrivateKey` branded type — its `toJSON()` is `[REDACTED]`. Both brands enforce the security contracts documented in `specs/01-prd.md` §Security Guarantee.

**Reference:** Phase 2 `02-crypto-utils/specs/` for the secp256k1 + keccak256 + EIP-55 implementations. D-03 (in this phase's CONTEXT) for the routing decision.

### Step 6 — Keystore Encryption (Optional)

Private keys are bearer credentials — anyone who reads them controls the funds. Storing them on disk in plaintext is the single most consequential mistake a wallet library can enable. The keystore format solves three problems:

1. **Confidentiality:** AES-256-GCM encrypts the private key under a password-derived AES key. An attacker who exfiltrates the `.keystore.json` file but does not know the password cannot recover the key.
2. **Authenticity:** AES-GCM is AEAD (authenticated encryption with associated data). Any tampering with the ciphertext is detected on decrypt and fails closed — the decryption function throws rather than returning wrong-but-valid-looking bytes.
3. **Password stretching:** scrypt (`N=2¹⁴, r=8, p=1`) transforms the password into a 256-bit AES key. The memory-hardness (16 MiB RAM per attempt) defeats GPU brute-force — an attacker that can run billions of PBKDF2 attempts per second drops to hundreds of scrypt attempts per second.

The pipeline:

```
Password (user input)
   ↓ scrypt(password, salt, { N: 2^14, r: 8, p: 1, dkLen: 32 })  via @noble/hashes
AES-256 Key (32 bytes)
   ↓ gcm(key, iv=randomBytes(12)).encrypt(privateKeyBytes)        via @noble/ciphers
Encrypted output: [ciphertext || authTag (16 bytes)]
   ↓ split ciphertext and authTag; serialize to JSON
{ version:1, kdf:"scrypt", salt:"0x…", iv:"0x…", authTag:"0x…", ciphertext:"0x…" }
```

Decryption runs the same pipeline in reverse: scrypt the password with the stored salt to recover the AES key, reassemble `ciphertext || authTag`, call `gcm(key, iv).decrypt()`. If the password is wrong OR the ciphertext was tampered, the GCM auth check fails and `.decrypt()` throws — no plaintext is returned. The user-facing error is the generic `'Decryption failed'` (no oracle distinguishing wrong-password from tampered-ciphertext — see HDWL-04 §Error Handling for the two-tier model).

**Reference:** `specs/04-keystore-spec.md` (HDWL-04) and `specs/09-adr-004-aes-gcm.md` (ADR-004) for the format and the rationale.

---

## The Watch-Only Branch (Step 5b)

The right-hand branch of the diagram — `Account xpub → Watcher-derived Address` — is the watch-only wallet pattern. It uses the same BIP-32 non-hardened derivation algorithm as Step 4d/4e, but starts from a public-only HDKey reconstructed from a Base58Check-encoded `xpub` string.

```
exportXpub(seed, { account: 0 })
   ↓
"xpub6E8..." (78-byte payload, Base58Check-encoded)
   ↓ HDKey.fromExtendedKey(xpub)
HDKey (privateKey: null, publicKey: 33 bytes, chainCode: 32 bytes, depth: 3)
   ↓ derive("m/0/0")  — non-hardened only
HDKey (privateKey: null, publicKey: derived, depth: 5)
   ↓ Phase 2 crypto-utils: publicKey → keccak256 → last 20 bytes → EIP-55
Address
```

The xpub at the account level (`m/44'/60'/0'`) is therefore the **boundary of public derivation**: from it, every receiving address `m/44'/60'/0'/0/N` for `N >= 0` can be enumerated without any private key. The consumer (a `tx-indexer`, a `crypto-tax` dashboard, a hardware-wallet companion app) imports the xpub, derives addresses for monitoring, and never has signing authority.

The chain code embedded in the xpub is sensitive material (see HDWL-05 §Pitfall 3) — a leak of a single child private key plus the chain code allows an attacker to compute the parent private key. So while the xpub is safe to share with trusted watch-only consumers, it is NOT public-public — it should not appear in analytics logs or error reports.

**Reference:** `specs/05-xpub-spec.md` (HDWL-05). Account discovery via the BIP-44 gap-limit (20 consecutive unused addresses) lives in `specs/11-consumer-docs.md` (HDWL-09) per D-16.

---

## Why This Design

### Why mnemonic vs raw key

Raw 32-byte secp256k1 private keys are 64 hex characters — humanly impossible to memorize, awkward to write on paper, easy to mistype. The BIP-39 mnemonic encoding gives the same 128 bits of entropy a human-friendly representation:

- **Memorable:** 12 short, common English words
- **Transcribable:** can be written on paper without errors (the wordlist is designed so that no two words share their first 4 characters)
- **Standardized:** every BIP-39-compliant wallet (every major Ethereum wallet) produces the same seed from the same mnemonic, so a user can "import" their wallet across vendors

The checksum (Step 1) catches single-word typos before they cause a wrong seed. The optional passphrase (Step 2) adds a second factor without changing the mnemonic format.

### Why BIP-44 paths

BIP-44 layers a structured convention on top of BIP-32's "derive any 32-bit child" primitive. The path `m/44'/60'/0'/0/N` encodes four facts about a key:

- `44'` — this is a BIP-44 wallet (purpose-versioned)
- `60'` — Ethereum (SLIP-44 coin type 60)
- `0'` — first account
- `0/N` — Nth receiving address

The first three levels are hardened to prevent cross-purpose, cross-coin, and cross-account leak propagation. The last two are non-hardened to enable the watch-only branch. This split is the load-bearing design decision in BIP-44 — see `specs/03-bip32-44-spec.md` §BIP-44 Derivation Path Convention for the full rationale, and `bip44-paths.md` (VALT-05, plan 03-04) for the vault-grade explanation.

### Why AES-256-GCM + scrypt for keystore

`hd-wallet-core` chose AES-256-GCM (cipher) + scrypt (KDF) over alternatives:

- **AES-256-GCM** is AEAD (authenticated encryption) — confidentiality and integrity in one primitive, no separate HMAC plumbing. It is the modern default for "encrypt this private key" use cases.
- **scrypt** is memory-hard — resistant to GPU brute-force in a way PBKDF2 is not. The `N=2¹⁴` parameter set is RFC 7914's "interactive login" recommendation, producing ~100–250 ms unlock latency on a 2020-era laptop.

The IV freshness requirement (NORMATIVE in HDWL-04 §IV Freshness) is the load-bearing implementation contract — IV reuse in AES-GCM destroys both confidentiality AND authentication (the attacker recovers `P1 ⊕ P2` AND can forge tags). See ADR-004 §Consequences for the full analysis.

### Why route through `@thyfus-labs/crypto-utils` for signing

`hd-wallet-core` does not import `@noble/curves` directly (D-03). All secp256k1 signing and address derivation routes through `@thyfus-labs/crypto-utils`. This keeps the cryptographic supply chain centralized: `crypto-utils` is the single audited entry point for the suite of `@noble`-backed primitives used across the entire portfolio (`hd-wallet-core`, `smart-wallet`, `tx-indexer`, `crypto-tax`). A future security review only needs to audit one package's boundary — and the branded `Address` / `PrivateKey` / `HexString` types are produced by exactly one factory, used everywhere.

---

## Integration: Phase 5 smart-wallet (HDWL-11)

`hd-wallet-core` is consumed by the Phase 5 `smart-wallet` (ERC-4337 smart account + NestJS bundler). The integration pattern uses two `hd-wallet-core` primitives:

1. **`deriveKey(seed, { index: 0 })`** — produces the EOA owner key for the smart account. The smart account contract uses this owner address as the `signer` parameter to its CREATE2 deployment; the smart account address is deterministic from the owner.
2. **`exportXpub(seed, { account: 0 })`** — produces the watch-only xpub for the `tx-indexer` to monitor UserOperation outcomes without holding the bundler's signing key.

The shared contract is `@thyfus-labs/crypto-utils`'s branded types — `PrivateKey` produced by `hd-wallet-core.deriveKey` is structurally identical to one consumed by `@thyfus-labs/crypto-utils.signMessage` (which is called by the bundler to sign `userOpHash`). The `[REDACTED]` serialization guarantee (HDWL-07 §Section 4) holds across the integration boundary — the bundler's logs, traces, and error reports cannot leak the owner key even if the implementer forgets to redact a logged variable.

The CLI `hd-wallet sign --keystore <path> --password <password>` is the user-facing entry point for signing UserOperations from a stored owner key. Phase 5 planning artifacts (when published) will reference this command directly.

**Reference:** `specs/11-consumer-docs.md` (HDWL-09) §"Integration: Phase 5 smart-wallet" for the worked example. `specs/06-cli-spec.md` (HDWL-06) for the CLI grammar.

---

## Cross-References

- `specs/01-prd.md` (HDWL-01) — library API and Security Guarantee
- `specs/02-bip39-spec.md` (HDWL-02) — BIP-39 normative contract (Steps 1–2)
- `specs/03-bip32-44-spec.md` (HDWL-03) — BIP-32/44 normative contract (Steps 3–4)
- `specs/04-keystore-spec.md` (HDWL-04) — keystore format (Step 6)
- `specs/05-xpub-spec.md` (HDWL-05) — xpub format and the watch-only branch
- `specs/06-cli-spec.md` (HDWL-06) — CLI grammar (`hd-wallet generate | derive | sign | export-xpub`)
- `specs/07-tdd-spec.md` (HDWL-07) — ground-truth vectors anchoring the chain
- `specs/08-adr-003-scure.md` — `@scure/bip39` + `@scure/bip32` rationale
- `specs/09-adr-004-aes-gcm.md` — AES-256-GCM + scrypt rationale and IV reuse pitfall
- `specs/10-adr-005-curves-v2.md` — `noble`/`scure` v2 ecosystem upgrade
- `specs/11-consumer-docs.md` (HDWL-09) — copy-paste use-case walkthroughs (including Phase 5 integration)
- Phase 2 ADR-001 (`02-crypto-utils/specs/07-adr-001-noble-curves.md`) — the `@noble/curves` choice that backs Step 5
- Vault articles (plan 03-04): `bip39-mnemonic.md` (VALT-03), `bip32-hd-derivation.md` (VALT-04, flagship), `bip44-paths.md` (VALT-05), `aes-256-gcm.md` (VALT-06)
