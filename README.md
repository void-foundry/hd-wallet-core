# @void-foundry/hd-wallet-core

![ci](https://github.com/void-foundry/hd-wallet-core/actions/workflows/ci.yml/badge.svg) ![license](https://img.shields.io/badge/license-MIT-blue) ![node](https://img.shields.io/badge/node-22.x-brightgreen) ![npm](https://img.shields.io/npm/v/@void-foundry%2Fhd-wallet-core.svg)

BIP-39/32/44 wallet core plus CLI.

## Architecture

```mermaid
flowchart TD
    CLI[hd-wallet CLI] --> Core[hd-wallet-core]
    Core --> BIP39[@scure/bip39]
    Core --> BIP32[@scure/bip32]
    Core --> Utils[@void-foundry/crypto-utils]
```

## Key Decisions
- `@scure/*` for BIP standards.
- Keystore encrypted with scrypt + AES-GCM.
- CLI outputs JSON for automation.

## Quick Start
```bash
npm install
npm run build
node dist/cli.js --help
```

## Specs
- `docs/specs/`
