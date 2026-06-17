/**
 * Smoke tests for the hd-wallet CLI binary (dist/cli.js).
 * These tests require `pnpm build` to have run first.
 */
import { describe, it, expect } from 'vitest';
import { execSync } from 'node:child_process';

const CLI = 'node dist/cli.js';
const CWD = '/Users/thyfus/Documents/void-foundry/hd-wallet-core';

const METAMASK_MNEMONIC =
  'erosion alien occur share addict office hip pumpkin spoon egg drift supreme';

describe('CLI smoke tests', () => {
  it('generate --words 12 returns valid JSON with mnemonic, rootKey, xpub', () => {
    const stdout = execSync(`${CLI} generate --words 12`, {
      cwd: CWD,
      encoding: 'utf8',
      stdio: ['inherit', 'pipe', 'pipe'],
    });
    const result = JSON.parse(stdout) as { mnemonic?: string; rootKey?: string; xpub?: string };
    expect(result).toHaveProperty('mnemonic');
    expect(result).toHaveProperty('rootKey');
    expect(result).toHaveProperty('xpub');
    // rootKey must be a real xprv, not the old stub
    expect(result.rootKey).toMatch(/^xprv/);
    // mnemonic must be 12 words
    expect(result.mnemonic!.split(' ').length).toBe(12);
  });

  it('sign with unrecognized option exits non-zero', () => {
    expect(() => {
      execSync(`${CLI} sign --private-key foo`, {
        cwd: CWD,
        stdio: 'pipe',
      });
    }).toThrow();
  });

  it('--msg alias is wired: sign --msg produces JSON with correct message field', () => {
    const stdout = execSync(`${CLI} sign --mnemonic '${METAMASK_MNEMONIC}' --msg "hello alias"`, {
      cwd: CWD,
      encoding: 'utf8',
      stdio: ['inherit', 'pipe', 'pipe'],
    });
    const result = JSON.parse(stdout) as { message?: string };
    expect(result.message).toBe('hello alias');
  });
});
