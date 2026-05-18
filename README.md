# 🪪 hd-wallet-core

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![CI](https://github.com/void-foundry/hd-wallet-core/actions/workflows/ci.yml/badge.svg)](https://github.com/void-foundry/hd-wallet-core/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/@void-foundry/hd-wallet-core.svg)](https://www.npmjs.com/package/@void-foundry/hd-wallet-core)

**BIP-39 / BIP-32 / BIP-44 HD wallet library + CLI.** Generate mnemonics, derive Ethereum addresses, encrypt private keys (scrypt + AES-256-GCM), and export watch-only xpubs.

---

## What It Is

`hd-wallet-core` implements the standards used by every Ethereum software wallet (MetaMask, Phantom, Trust Wallet, Ledger Live). It provides a TypeScript library and a companion CLI (`hd-wallet`) for generating mnemonics, deriving child keys, signing messages, encrypting keystores, and exporting xpubs — all with a security-first design: private keys never appear in logs or shell history.

---

## Architecture

```mermaid
flowchart TD
    User["Developer / Wallet Consumer"]
    CLI["hd-wallet CLI<br/>(generate · derive · sign · export-xpub)"]
    Lib["hd-wallet-core (library)<br/>generateMnemonic · deriveKey · encryptKeystore · exportXpub"]
    Scure["@scure/bip39 + @scure/bip32<br/>(BIP-39 / BIP-32 primitives)"]
    Utils["@void-foundry/crypto-utils<br/>(signMessage · recoverAddress · branded types)"]
    Noble["@noble/curves v2 · @noble/hashes · @noble/ciphers<br/>(internal — not re-exported)"]

    User --> CLI
    User -->|"import { ... }"| Lib
    CLI --> Lib
    Lib --> Scure
    Lib -->|signing only| Utils
    Utils -->|internal| Noble
    Scure -->|internal| Noble
