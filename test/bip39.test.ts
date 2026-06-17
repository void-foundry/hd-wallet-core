import { describe, it, expect } from 'vitest';
import { entropyToMnemonic, mnemonicToSeedSync, mnemonicToSeed } from '../src/index';

describe('BIP-39 entropyToMnemonic (Trezor vectors)', () => {
  const vectors = [
    {
      entropy: '00000000000000000000000000000000',
      mnemonic:
        'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about',
    },
    {
      entropy: '7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f',
      mnemonic: 'legal winner thank year wave sausage worth useful legal winner thank yellow',
    },
    {
      entropy: '80808080808080808080808080808080',
      mnemonic: 'letter advice cage absurd amount doctor acoustic avoid letter advice cage above',
    },
  ];

  it.each(vectors)('entropy $entropy → expected mnemonic', ({ entropy, mnemonic }) => {
    const bytes = Uint8Array.from(Buffer.from(entropy, 'hex'));
    expect(entropyToMnemonic(bytes)).toBe(mnemonic);
  });
});

describe('BIP-39 mnemonicToSeedSync (Trezor vectors, passphrase=TREZOR)', () => {
  const vectors = [
    {
      mnemonic:
        'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about',
      seed: 'c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04',
    },
    {
      mnemonic: 'legal winner thank year wave sausage worth useful legal winner thank yellow',
      seed: '2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd6fa457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607',
    },
    {
      mnemonic: 'letter advice cage absurd amount doctor acoustic avoid letter advice cage above',
      seed: 'd71de856f81a8acc65e6fc851a38d4d7ec216fd0796d0a6827a3ad6ed5511a30fa280f12eb2e47ed2ac03b5c462a0358d18d69fe4f985ec81778c1b370b652a8',
    },
  ];

  it.each(vectors)('mnemonic → seed (passphrase=TREZOR)', ({ mnemonic, seed }) => {
    const derived = mnemonicToSeedSync(mnemonic, 'TREZOR');
    expect(Buffer.from(derived).toString('hex')).toBe(seed);
  });
});

describe('BIP-39 mnemonicToSeedSync error path', () => {
  it('throws InvalidMnemonicError for invalid mnemonic', () => {
    expect(() => mnemonicToSeedSync('invalid mnemonic phrase here')).toThrow(
      'Invalid or misspelled mnemonic',
    );
  });
});

describe('BIP-39 mnemonicToSeed (async variant)', () => {
  it('async mnemonicToSeed returns the same bytes as mnemonicToSeedSync', async () => {
    const mnemonic =
      'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
    const sync = mnemonicToSeedSync(mnemonic, 'TREZOR');
    const async_ = await mnemonicToSeed(mnemonic, 'TREZOR');
    expect(Buffer.from(async_).toString('hex')).toBe(Buffer.from(sync).toString('hex'));
  });

  it('async mnemonicToSeed throws InvalidMnemonicError for invalid mnemonic', async () => {
    await expect(async () => mnemonicToSeed('invalid mnemonic phrase here')).rejects.toThrow(
      'Invalid or misspelled mnemonic',
    );
  });
});
