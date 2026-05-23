# CLI Spec — hd-wallet

**Artifact:** HDWL-06
**Phase:** 3 — hd-wallet-core
**Plan:** 03-02

---

## Overview

`hd-wallet` is the command-line entry point shipped by `hd-wallet-core`. It exposes four commands: `generate`, `derive`, `sign`, and `export-xpub`. The design goal is "scriptable, JSON-structured, and security-aware" — every command produces JSON on stdout that can be piped through `jq`, and every command is built around the assumption that the user is operating with sensitive cryptographic material in a shared shell environment where shell history, process listings, and terminal scroll buffers are all hostile surfaces.

This spec is the normative contract for the CLI surface. Implementations MUST conform to the command signatures, output schemas, and security rules below. Acceptance tests in HDWL-07 will assert against this spec verbatim.

---

## General Principles

> **NORMATIVE — JSON-to-stdout (D-05):** All CLI commands produce a single, self-contained JSON object on stdout on success. Errors produce a JSON object on stderr with `{"error": "...", "code": "..."}`. There are no interactive prompts, no plain-text "success" messages, no progress bars, no spinners on stdout. The CLI is designed for composition with shell tools:
>
> ```sh
> hd-wallet generate | jq -r '.mnemonic' > mnemonic.txt   # but DON'T do this — see below
> hd-wallet derive --index 5 | jq -r '.address'
> ```
>
> Any non-JSON output on stdout is a bug. Implementations MUST NOT print banners, version strings, or human-readable status text to stdout. The `--help` and `--version` flags are the only exceptions and they print to stdout in plain text per POSIX convention.

> **NORMATIVE — No raw private keys as CLI arguments (D-06):** No `hd-wallet` command accepts a raw private key, mnemonic, xprv, or password as a positional argument or as the value of a `--flag`. Sensitive material enters the CLI only through:
>
> 1. **Keystore files** (`.keystore.json` per HDWL-04) — referenced by path with `--keystore <path>`.
> 2. **Passwords** for keystore decryption — passed via `--password <password>` (a deliberate, documented exception; see `hd-wallet sign` §Security Design for the rationale and mitigations).
> 3. **Standard input** (`stdin`) — for the `generate` command's optional entropy-from-stdin mode.
>
> CLI flags are exposed to all of the following permanent records:
>
> - Shell history files (`~/.bash_history`, `~/.zsh_history`, `~/.local/share/fish/fish_history`)
> - The kernel process listing (`ps aux`, `/proc/<pid>/cmdline`) for the lifetime of the process — visible to other users on multi-user systems and to any monitoring/observability agent
> - Terminal scroll buffer and any tmux/screen logging
> - Shell prompt last-command variables and history substitution (`!!`, `^foo^bar`)
>
> A private key that appears in any of those is permanently compromised. Treat exposure as equivalent to publishing the key — rotate immediately.

> **NORMATIVE — Output redaction in branded types:** All `privateKey` fields in CLI output use the `PrivateKey` branded type from `@thyfus-labs/crypto-utils`. The branded type's `toJSON()` returns the actual hex value (so `JSON.stringify(result)` produces the canonical output documented in this spec), but its `toString()` returns `[REDACTED]`. This protects against accidental string interpolation in logging libraries that call `.toString()` instead of `JSON.stringify()`.

---

## Command: `hd-wallet generate`

### Synopsis

```
hd-wallet generate [--words 12|24] [--network mainnet|sepolia]
```

### Description

Generates a fresh BIP-39 mnemonic from cryptographically secure entropy, derives the BIP-32 master key, and exports the account-level xpub for `m/44'/60'/0'`. Outputs the root private extended key and the account xpub. Does NOT derive child keys.

### Flags

| Flag        | Default     | Values            | Description                                                                                   |
| ----------- | ----------- | ----------------- | --------------------------------------------------------------------------------------------- |
| `--words`   | `12`        | `12` or `24`      | Mnemonic length. 12 words = 128 bits of entropy, 24 words = 256 bits.                          |
| `--network` | `mainnet`   | `mainnet`, `sepolia` | Selects BIP-32 version bytes (per HDWL-05). Affects the prefix of `rootKey` and `xpub`. |

### Output Schema (D-08: root-only)

```json
{
  "mnemonic": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
  "rootKey": "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
  "xpub": "xpub6E8...account-level-xpub-at-m/44'/60'/0'..."
}
```

| Field      | Type    | Description                                                                                                              |
| ---------- | ------- | ------------------------------------------------------------------------------------------------------------------------ |
| `mnemonic` | string  | Space-separated BIP-39 mnemonic (12 or 24 words, per `--words`).                                                          |
| `rootKey`  | string  | The master xprv at depth 0 (`m`). Sensitive — equivalent to the mnemonic.                                                |
| `xpub`     | string  | The account-level xpub at `m/44'/60'/0'`. Safe to share with watch-only consumers (per HDWL-05).                          |

> **NORMATIVE — Principle of least exposure (D-08):** `hd-wallet generate` outputs the ROOT extended key and the ACCOUNT xpub — and nothing else. It explicitly does NOT derive or display child private keys or child addresses. Principle of least exposure: every additional private-key-bearing field in the output is one more thing on the user's terminal scrollback that an attacker can recover from a screenshot, a screen-share recording, or a shoulder-surfing camera. To get child keys, the user runs a separate command (`hd-wallet derive --index 0`), at which point they have made an explicit, scoped decision about which child key they need.

> **WARNING:** The output of `hd-wallet generate` contains your mnemonic and your root private key. ANY of:
>
> - Piping to a file without encrypting it immediately
> - Leaving it on screen
> - Letting it scroll off into the terminal scroll buffer
> - Running `history` or pressing the up-arrow afterwards in a shell that logs commands
>
> compromises the wallet permanently. Recommended workflow:
>
> 1. Run `hd-wallet generate` in a fresh, full-screen terminal session.
> 2. Pipe directly into a keystore-encryption tool or transcribe the mnemonic to physical paper.
> 3. Clear the terminal (`clear && printf '\033[3J'` to also wipe scrollback on most terminals).
> 4. Close the terminal session.

### Example

```sh
$ hd-wallet generate --words 24 --network mainnet
{
  "mnemonic": "legal winner thank year wave sausage worth useful legal winner thank yellow legal winner thank year wave sausage worth useful legal winner thank yellow",
  "rootKey": "xprv9s21ZrQH143K...",
  "xpub": "xpub6E8..."
}
```

---

## Command: `hd-wallet derive`

### Synopsis

```
hd-wallet derive --keystore <path> --password <password> --index <N>
                  [--account <A>] [--path "m/44'/60'/A'/0/N"]
                  [--network mainnet|sepolia]
```

### Description

Derives a single child key at a specified BIP-44 path from a stored mnemonic. Outputs the derivation path, the child private key, and the corresponding Ethereum address. The mnemonic/root key is loaded from a keystore file — `hd-wallet derive` cannot operate on a mnemonic passed as a flag.

### Flags

| Flag         | Default              | Values             | Description                                                                                            |
| ------------ | -------------------- | ------------------ | ------------------------------------------------------------------------------------------------------ |
| `--keystore` | required             | path               | Path to a `.keystore.json` file containing the encrypted mnemonic or root key (per HDWL-04).            |
| `--password` | required             | string             | Password for keystore decryption. See `hd-wallet sign` §Security Design for the exposure trade-offs.  |
| `--index`    | required (unless `--path`) | integer 0..(2^31-1) | Address index `N` in the BIP-44 path. Expands as documented below.                                  |
| `--account`  | `0`                  | integer 0..(2^31-1) | BIP-44 account index `A`. Affects the hardened account segment of the path.                          |
| `--path`     | (computed from above) | BIP-32 path string | Custom BIP-32 path. If provided, overrides `--index` and `--account`. See expansion rules below.       |
| `--network`  | `mainnet`            | `mainnet`, `sepolia` | Selects BIP-32 version bytes for the keystore's stored root key.                                     |

### --index and --path Expansion (D-07)

> **NORMATIVE — BIP-44 path expansion:**
>
> - `--index N` (with default `--account 0`) expands to BIP-44 path `m/44'/60'/0'/0/N`
> - `--account A --index N` expands to BIP-44 path `m/44'/60'/A'/0/N`
> - `--path "m/..."` uses the path string VERBATIM and overrides both `--index` and `--account`. Implementations MUST emit a warning to stderr (`{"warning": "..."}`) if `--path` is provided alongside `--index` or `--account`, naming the overridden flags.
>
> Implementations MUST include the `--index` → path expansion in the `--help` output so that a user reading the help text learns the BIP-44 convention (`44'` = purpose, `60'` = Ethereum coin type, `A'` = account, `0` = external/change chain, `N` = address index) without needing to consult external documentation. This is a deliberate pedagogical decision: the CLI doubles as a teaching surface for the BIP-44 path structure.

The expansion is performed CLIENT-SIDE — the user can verify the path they are actually deriving by inspecting the `path` field in the JSON output. This protects against a user who passes `--index 5` thinking they will get `m/44'/60'/0'/0/5` but who is on a forked build that silently changes the coin type.

### Output Schema

```json
{
  "index": 5,
  "account": 0,
  "path": "m/44'/60'/0'/0/5",
  "privateKey": "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318",
  "address": "0xc2D7CF95645D33006175B78989035C7c9061d3F9"
}
```

| Field         | Type        | Description                                                                                                   |
| ------------- | ----------- | ------------------------------------------------------------------------------------------------------------- |
| `index`       | integer     | The `N` value from `--index`. Echoed for self-documentation in scripted pipelines.                             |
| `account`     | integer     | The `A` value from `--account`. Echoed for self-documentation.                                                 |
| `path`        | string      | The fully-expanded BIP-32 path actually derived. Always present so the user can verify expansion.              |
| `privateKey`  | hex string  | 32-byte private key, `0x`-prefixed lowercase hex. Wrapped in the `PrivateKey` branded type (per Phase 2).      |
| `address`     | hex string  | EIP-55 checksummed Ethereum address derived from `privateKey`.                                                  |

> **WARNING:** The `privateKey` field is the actual private key for the derived address. It can sign any transaction from that address. Treat the output of `hd-wallet derive` with the same care as `hd-wallet generate` — never log it, never leave it on screen, clear the terminal after use. If you only need the address (not the key), use `hd-wallet export-xpub` and derive from the xpub instead.

### Example

```sh
$ hd-wallet derive --keystore ./wallet.keystore.json --password '...' --index 0
{
  "index": 0,
  "account": 0,
  "path": "m/44'/60'/0'/0/0",
  "privateKey": "0x...",
  "address": "0x5aAeb6..."
}
```

---

## Command: `hd-wallet sign`

### Synopsis

```
hd-wallet sign --message <msg> --keystore <path> --password <password>
               [--index <N>] [--account <A>] [--path "m/..."]
```

### Description

Signs an arbitrary UTF-8 message using EIP-191 personal-sign over a private key derived from the keystore at the specified BIP-44 path. Outputs the message, the compact signature, and the signer's address.

The signing operation is delegated to `signMessage` from `@thyfus-labs/crypto-utils` (Phase 2) — `hd-wallet sign` is a thin orchestration layer that handles keystore decryption, key derivation, and JSON output formatting.

### Flags

| Flag         | Default                       | Values             | Description                                                                                                  |
| ------------ | ----------------------------- | ------------------ | ------------------------------------------------------------------------------------------------------------ |
| `--message`  | required                      | string             | The UTF-8 message to sign. EIP-191 prefix is applied automatically (per `crypto-utils` `signMessage` spec). |
| `--keystore` | required                      | path               | Path to a `.keystore.json` file (per HDWL-04).                                                               |
| `--password` | required                      | string             | Password for keystore decryption. See Security Design below.                                                  |
| `--index`    | `0`                           | integer            | Address index (same semantics as `hd-wallet derive --index`).                                                |
| `--account`  | `0`                           | integer            | BIP-44 account index.                                                                                        |
| `--path`     | (computed)                    | BIP-32 path string | Custom path; overrides `--index` and `--account`.                                                            |

### Security Design (D-06)

> **NORMATIVE:** The private key used for signing is loaded from a `.keystore.json` file at the path specified by `--keystore`. The private key is NEVER passed as a CLI flag, positional argument, or environment variable. Any future addition of a `--private-key` or `--mnemonic` flag is a security regression and MUST be rejected at code review.
>
> The rationale: CLI flags and arguments are visible in
>
> - `ps aux` and `/proc/<pid>/cmdline` for the lifetime of the process (visible to any user on the system, including system-monitoring agents, on multi-user hosts)
> - Shell history files (`~/.bash_history`, `~/.zsh_history`, `~/.local/share/fish/fish_history`) — typically world-readable on default umask, archived in dotfiles repos, synced to cloud backup
> - Terminal scroll buffer — visible after the process exits and persisted by tmux/screen logging
> - The shell's `$!` and `!!` history-substitution mechanics, and any shell-history-search plugins
>
> A private key exposed in any of these channels is compromised in a way that is not detectable by the user (the attacker reads silently) and not recoverable (the private key cannot be rotated without first knowing every address derived from it). The keystore workflow forces the private key to be encrypted at rest (AES-256-GCM, per HDWL-04) and decrypted only in the memory of the running `hd-wallet sign` process — never written to disk in cleartext, never visible to other processes on the system.

> **NORMATIVE — Password exposure trade-off:** `--password` is the deliberate exception to the "no sensitive material in flags" rule. The trade-off is documented and accepted:
>
> - A keystore password is "something you know" — the same secret you would type into any login prompt. Exposure in shell history is bad but recoverable (the user can re-encrypt the keystore with a new password).
> - A private key is "what you have" — the bearer credential itself. Exposure is unrecoverable (the user must rotate to a new key and migrate all funds).
> - Implementations MAY add a `--password-stdin` mode in a future version (read password from stdin instead of a flag) to eliminate even the password-history-exposure surface. For the MVP, `--password` as a flag is acceptable with prominent documentation.

### Output Schema

```json
{
  "message": "Hello, Ethereum",
  "path": "m/44'/60'/0'/0/0",
  "signer": "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
  "signature": {
    "r": "0x...",
    "s": "0x...",
    "v": 1
  },
  "compactSignature": "0x...(65-byte hex)"
}
```

| Field              | Type     | Description                                                                                                              |
| ------------------ | -------- | ------------------------------------------------------------------------------------------------------------------------ |
| `message`          | string   | The original message, echoed.                                                                                            |
| `path`             | string   | Full BIP-32 path of the signing key, for auditability.                                                                   |
| `signer`           | hex      | EIP-55 checksummed Ethereum address corresponding to the signing key. The verifier computes this independently via `recoverAddress(message, signature)` and compares. |
| `signature.r`      | hex      | 32-byte `r` component of the ECDSA signature.                                                                            |
| `signature.s`      | hex      | 32-byte `s` component of the ECDSA signature.                                                                            |
| `signature.v`      | integer  | Recovery byte, `0` or `1` (modern Ethereum convention; not `27`/`28`).                                                   |
| `compactSignature` | hex      | 65-byte compact form (`r || s || v`), `0x`-prefixed lowercase. The format expected by most smart-contract `ecrecover` consumers. |

### Example

```sh
$ hd-wallet sign --message "Hello, Ethereum" \
                  --keystore ./wallet.keystore.json \
                  --password 'correcthorsebatterystaple' \
                  --index 0
{
  "message": "Hello, Ethereum",
  "path": "m/44'/60'/0'/0/0",
  "signer": "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
  "signature": { "r": "0x...", "s": "0x...", "v": 1 },
  "compactSignature": "0x..."
}
```

---

## Command: `hd-wallet export-xpub`

### Synopsis

```
hd-wallet export-xpub --keystore <path> --password <password>
                       [--account <A>] [--network mainnet|sepolia]
```

### Description

Decrypts the keystore, derives the BIP-44 account-level extended key at `m/44'/60'/A'`, and outputs the corresponding xpub. Does NOT output any private key material.

### Flags

| Flag         | Default     | Values               | Description                                                                |
| ------------ | ----------- | -------------------- | -------------------------------------------------------------------------- |
| `--keystore` | required    | path                 | Path to a `.keystore.json` file (per HDWL-04).                              |
| `--password` | required    | string               | Password for keystore decryption.                                          |
| `--account`  | `0`         | integer              | BIP-44 account index `A`.                                                  |
| `--network`  | `mainnet`   | `mainnet`, `sepolia` | Selects BIP-32 version bytes per HDWL-05.                                  |

### Output Schema

```json
{
  "account": 0,
  "path": "m/44'/60'/0'",
  "xpub": "xpub6E8..."
}
```

| Field     | Type    | Description                                                                                |
| --------- | ------- | ------------------------------------------------------------------------------------------ |
| `account` | integer | The `A` value from `--account`. Echoed for self-documentation.                              |
| `path`    | string  | The fully-expanded account-level BIP-32 path. Always `m/44'/60'/A'` for some integer `A`.   |
| `xpub`    | string  | The Base58Check-encoded extended public key. Safe to share with watch-only consumers.       |

> **NOTE (non-normative):** The output of `hd-wallet export-xpub` contains NO private key material. The xpub is safe to share with watch-only consumers (tx-indexer, crypto-tax, a dashboard) per HDWL-05. The chain code embedded in the xpub is still sensitive in combination with leaked child private keys (see HDWL-05 §Pitfall 3) — but in isolation, the xpub can be transmitted, logged, and stored in less-protected channels than the keystore itself.

### Example

```sh
$ hd-wallet export-xpub --keystore ./wallet.keystore.json --password '...'
{
  "account": 0,
  "path": "m/44'/60'/0'",
  "xpub": "xpub6E8..."
}
```

---

## Error Output Format

> **NORMATIVE:** All errors emit a single JSON object to **stderr** (not stdout). The process exit code is non-zero. stdout is empty when an error occurs.

```json
{
  "error": "Human-readable error message (OWASP-safe per the two-tier error model)",
  "code": "ERROR_CODE_CONSTANT"
}
```

| `code`                          | When                                                              | `error` message (user-facing)                 |
| ------------------------------- | ----------------------------------------------------------------- | --------------------------------------------- |
| `KEYSTORE_DECRYPT_FAILED`       | Wrong password OR tampered keystore (see HDWL-04 two-tier model)   | `'Decryption failed'`                          |
| `KEYSTORE_FORMAT_INVALID`       | Keystore JSON is malformed or missing required fields              | `'Invalid keystore file'`                      |
| `KEYSTORE_VERSION_UNSUPPORTED`  | `version` field is not `1`                                         | `'Unsupported keystore version'`               |
| `KEYSTORE_FILE_NOT_FOUND`       | `--keystore <path>` does not exist or is unreadable                | `'Keystore file not found or unreadable'`      |
| `INVALID_MNEMONIC`              | Stored mnemonic fails BIP-39 checksum (corrupted keystore content) | `'Invalid mnemonic'`                           |
| `INVALID_PATH`                  | `--path` value is not a valid BIP-32 path string                   | `'Invalid BIP-32 path'`                        |
| `INVALID_INDEX`                 | `--index` or `--account` is negative or >= 2^31                    | `'Index out of range'`                         |
| `INVALID_NETWORK`               | `--network` is not `mainnet` or `sepolia`                          | `'Unknown network'`                            |

Per the two-tier error model (established in Phase 2 and reinforced in HDWL-04 §Error Handling), the `error` message MUST NOT contain ciphertext bytes, plaintext fragments, the password, or any input value that could leak information to an attacker who provoked the error. The `code` field provides programmatic discrimination without requiring the user-facing message to differ.

---

## Common Pitfalls

### 1. Storing the `generate` output in shell history or a file

**Symptom:** A user runs `hd-wallet generate > wallet.txt`. The mnemonic and root xprv are now in `wallet.txt` in cleartext. Any process that can read the user's home directory — including periodic cloud-sync agents (Dropbox, Google Drive, iCloud Desktop & Documents), backup tools (Time Machine, restic, borgbackup), or accidentally-staged-and-committed git operations — has now exfiltrated the wallet. Additionally, `hd-wallet generate > wallet.txt` itself is permanently recorded in shell history.

**Fix:** Pipe the `generate` output directly into a tool that produces a `.keystore.json` (encrypting the mnemonic in-flight), or transcribe the mnemonic to physical paper / a hardware secrets device. Never write the raw mnemonic to disk in cleartext. After running `hd-wallet generate`, run `clear && printf '\033[3J'` to wipe the terminal scrollback, and if your shell is logging history, prepend the next command with a space (most shells skip space-prefixed commands from history) when running anything related to the just-generated wallet.

### 2. Passing `--password` in a script that lives in version control

**Symptom:** A deployment script or test fixture contains `hd-wallet sign --keystore prod.keystore.json --password 'hunter2'`. The script gets committed to git. The password is now in the git history, replicated to every clone of the repo (including stale clones on CI runners, developer laptops, and the GitHub mirror).

**Fix:** Pass the password through an environment variable that is sourced from a secret manager at runtime, not committed to the repo: `hd-wallet sign --password "$WALLET_PASSWORD" ...`. The shell expands `$WALLET_PASSWORD` before the process is launched, so the actual password appears in `ps aux` for the lifetime of the process — but at least it does not appear in the script file or in version control. For higher-security deployments, wait for the `--password-stdin` mode (deferred to a future version) and pipe the password from a secret-fetching subprocess.

### 3. Confusing `--index` and `--path` precedence

**Symptom:** A user runs `hd-wallet derive --index 5 --path "m/44'/60'/0'/0/0"`, expecting the CLI to error out or to combine the flags somehow. Instead, the CLI silently uses `--path` and ignores `--index`. The resulting `address` is `m/44'/60'/0'/0/0`, not `m/44'/60'/0'/0/5`. The user signs a transaction from the wrong address.

**Fix:** Implementations MUST emit a `{"warning": "..."}` to stderr when `--path` is provided alongside `--index` or `--account`, naming the overridden flags. The JSON output `path` field always reflects the actually-derived path, so a script that asserts the expected path before signing catches the discrepancy. As a user habit: pick one flag style per script and stick to it — `--index` for typical BIP-44 use, `--path` only for non-standard paths.

### 4. Trusting the `signer` field without verifying

**Symptom:** A downstream verifier reads the `signer` field from `hd-wallet sign` output and uses it directly as the "this message was signed by X" claim. A malicious party crafts a JSON object with a hand-picked `signer` value that does not actually match the signature.

**Fix:** The `signer` field is provided for self-documentation and debugging convenience. Verifiers MUST recompute it by calling `recoverAddress(message, signature)` from `@thyfus-labs/crypto-utils` (Phase 2) and comparing — never trust a `signer` value that came from an untrusted source. The same rule applies to any field in the JSON output that purports to describe the cryptographic operation: re-derive locally, compare, accept.

### 5. Forgetting `--network sepolia` on testnet workflows

**Symptom:** A developer running end-to-end tests against Sepolia generates a wallet with `hd-wallet generate` (defaulting to mainnet), funds the resulting address from a Sepolia faucet (which works — Ethereum addresses do not differ across networks), and runs `hd-wallet export-xpub` (defaulting to mainnet) to share with a watch-only test harness. The harness parses the xpub prefix (`xpub` for mainnet, `tpub` for testnet) and configures itself for mainnet RPC. Sepolia transactions appear as missing.

**Fix:** Pass `--network sepolia` explicitly on every command in a testnet workflow. The address itself is network-agnostic (Ethereum addresses are not chain-tagged), but the xpub version bytes encode the network and downstream consumers branch on them. Wire the `--network` flag to an environment variable in CI: `--network "$ETHEREUM_NETWORK"` with `ETHEREUM_NETWORK=sepolia` set in the CI environment.

---

## Cross-References

- HDWL-04 (keystore spec, this plan): the `.keystore.json` format consumed by `--keystore <path>`.
- HDWL-05 (xpub spec, this plan): the xpub format produced by `hd-wallet export-xpub` and `hd-wallet generate`.
- Phase 2 `crypto-primitives` spec (UTILS-05): `signMessage` and `recoverAddress` are the underlying primitives invoked by `hd-wallet sign`.
- Phase 2 `branded-types` spec (UTILS-02): the `PrivateKey`, `Address`, and `HexString` branded types are the return shapes for the JSON output fields.
- HDWL-07 (TDD spec, plan 03-03): acceptance tests that assert CLI command outputs match this spec verbatim, including the JSON schema and the error-code mapping.
- HDWL-11 (consumer docs, plan 03-03): end-user walkthroughs that compose the CLI commands into wallet workflows.
