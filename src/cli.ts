#!/usr/bin/env node
import { Command } from 'commander';
import { runGenerate, runDerive, runSign, runExportXpub } from './cli-handlers.js';

const program = new Command();
program.name('hd-wallet');

// Shared error handler
function handleError(e: unknown): never {
  const err = e as { message?: string; code?: string };
  process.stderr.write(
    JSON.stringify({
      error: err.message ?? 'Unknown error',
      code: err.code ?? 'UNKNOWN',
    }) + '\n',
  );
  process.exit(1);
}

// ---------------------------------------------------------------------------
// generate
// ---------------------------------------------------------------------------

program
  .command('generate')
  .option('--words <n>', '12 or 24 word mnemonic', '12')
  .option('--network <n>', 'mainnet or sepolia', 'mainnet')
  .action((opts: { words: string; network: string }) => {
    const raw = Number(opts.words);
    if (raw !== 12 && raw !== 24) {
      handleError(new Error('--words must be 12 or 24'));
    }
    const words = raw as 12 | 24;
    const network = opts.network === 'sepolia' ? 'sepolia' : 'mainnet';
    try {
      const result = runGenerate({ words, network });
      process.stdout.write(JSON.stringify(result) + '\n');
    } catch (e) {
      handleError(e);
    }
  });

// ---------------------------------------------------------------------------
// derive
// ---------------------------------------------------------------------------

program
  .command('derive')
  .option('--keystore <path>', 'path to .keystore.json file')
  .option('--password <p>', 'keystore password')
  .option('--stdin-passphrase', 'read passphrase from stdin')
  .option('--mnemonic <m>', 'BIP-39 mnemonic (see security warning)')
  .option('--stdin-mnemonic', 'read mnemonic from stdin')
  .option('--index <n>', 'derivation index', '0')
  .option('--account <n>', 'account index', '0')
  .option('--path <p>', 'custom derivation path')
  .option('--network <n>', 'mainnet or sepolia', 'mainnet')
  .action(
    (opts: {
      keystore?: string;
      password?: string;
      stdinPassphrase?: boolean;
      mnemonic?: string;
      stdinMnemonic?: boolean;
      index: string;
      account: string;
      path?: string;
      network: string;
    }) => {
      if (opts.keystore === undefined && opts.mnemonic === undefined) {
        handleError(new Error('Must provide --keystore or --mnemonic'));
      }
      try {
        const deriveOpts: Parameters<typeof runDerive>[0] = {
          index: Number(opts.index),
          account: Number(opts.account),
          network: opts.network,
        };
        if (opts.keystore !== undefined) deriveOpts.keystore = opts.keystore;
        if (opts.mnemonic !== undefined) deriveOpts.mnemonic = opts.mnemonic;
        if (opts.password !== undefined) deriveOpts.password = opts.password;
        if (opts.stdinPassphrase !== undefined) deriveOpts.stdinPassphrase = opts.stdinPassphrase;
        if (opts.path !== undefined) deriveOpts.path = opts.path;
        const result = runDerive(deriveOpts);
        process.stdout.write(JSON.stringify(result) + '\n');
      } catch (e) {
        handleError(e);
      }
    },
  );

// ---------------------------------------------------------------------------
// sign
// ---------------------------------------------------------------------------

program
  .command('sign')
  .option('--keystore <path>', 'path to .keystore.json file')
  .option('--password <p>', 'keystore password')
  .option('--stdin-passphrase', 'read passphrase from stdin')
  .option('--mnemonic <m>', 'BIP-39 mnemonic (see security warning)')
  .option('--message <m>', 'message to sign')
  .option('--msg <m>', 'alias for --message') // D-06: --msg alias
  .option('--index <n>', 'derivation index', '0')
  .option('--account <n>', 'account index', '0')
  .option('--path <p>', 'custom derivation path')
  .action(
    (opts: {
      keystore?: string;
      password?: string;
      stdinPassphrase?: boolean;
      mnemonic?: string;
      message?: string;
      msg?: string;
      index: string;
      account: string;
      path?: string;
    }) => {
      const message = opts.message ?? opts.msg;
      if (message === undefined) {
        handleError(new Error('--message (or --msg) is required'));
      }
      try {
        const signOpts: Parameters<typeof runSign>[0] = {
          message,
          index: Number(opts.index),
          account: Number(opts.account),
        };
        if (opts.keystore !== undefined) signOpts.keystore = opts.keystore;
        if (opts.mnemonic !== undefined) signOpts.mnemonic = opts.mnemonic;
        if (opts.password !== undefined) signOpts.password = opts.password;
        if (opts.stdinPassphrase !== undefined) signOpts.stdinPassphrase = opts.stdinPassphrase;
        if (opts.path !== undefined) signOpts.path = opts.path;
        const result = runSign(signOpts);
        process.stdout.write(JSON.stringify(result) + '\n');
      } catch (e) {
        handleError(e);
      }
    },
  );

// ---------------------------------------------------------------------------
// export-xpub
// ---------------------------------------------------------------------------

program
  .command('export-xpub')
  .option('--keystore <path>', 'path to .keystore.json file')
  .option('--password <p>', 'keystore password')
  .option('--stdin-passphrase', 'read passphrase from stdin')
  .option('--mnemonic <m>', 'BIP-39 mnemonic (see security warning)')
  .option('--account <n>', 'account index', '0')
  .option('--network <n>', 'mainnet or sepolia', 'mainnet')
  .action(
    (opts: {
      keystore?: string;
      password?: string;
      stdinPassphrase?: boolean;
      mnemonic?: string;
      account: string;
      network: string;
    }) => {
      try {
        const xpubOpts: Parameters<typeof runExportXpub>[0] = {
          account: Number(opts.account),
          network: opts.network,
        };
        if (opts.keystore !== undefined) xpubOpts.keystore = opts.keystore;
        if (opts.mnemonic !== undefined) xpubOpts.mnemonic = opts.mnemonic;
        if (opts.password !== undefined) xpubOpts.password = opts.password;
        if (opts.stdinPassphrase !== undefined) xpubOpts.stdinPassphrase = opts.stdinPassphrase;
        const result = runExportXpub(xpubOpts);
        process.stdout.write(JSON.stringify(result) + '\n');
      } catch (e) {
        handleError(e);
      }
    },
  );

program.parse();
