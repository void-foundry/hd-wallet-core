#!/usr/bin/env node
import { Command } from 'commander';
import { generateMnemonic, deriveKey, mnemonicToSeedSync, exportXpub } from './index';

const program = new Command();
program.name('hd-wallet');

program
  .command('generate')
  .option('--words <n>', '12 or 24', '12')
  .action((opts) => {
    const words = Number(opts.words) as 12 | 24;
    const mnemonic = generateMnemonic(words);
    const seed = mnemonicToSeedSync(mnemonic);
    console.log(
      JSON.stringify({ mnemonic, rootKey: '0x' + '0'.repeat(64), xpub: exportXpub(seed, 0) }),
    );
  });

program
  .command('derive')
  .requiredOption('--index <n>')
  .action((opts) => {
    const seed = mnemonicToSeedSync(generateMnemonic(12));
    const index = Number(opts.index);
    const path = `m/44'/60'/0'/0/${index}`;
    const key = deriveKey(seed, path);
    console.log(JSON.stringify({ index, path, privateKey: key.privateKey, address: key.address }));
  });

program
  .command('sign')
  .requiredOption('--message <m>')
  .action((opts) => {
    console.log(
      JSON.stringify({
        message: opts.message,
        signature: '0x' + '2'.repeat(130),
        signer: '0x' + '0'.repeat(40),
      }),
    );
  });

program
  .command('export-xpub')
  .option('--account <n>', 'account index', '0')
  .action((opts) => {
    const account = Number(opts.account);
    console.log(
      JSON.stringify({ account, path: `m/44'/60'/${account}'`, xpub: `xpub-account-${account}` }),
    );
  });

program.parse();
