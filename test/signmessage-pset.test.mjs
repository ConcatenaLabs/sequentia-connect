// Unit tests for signMessage (#8), getUtxos, signPset, and broadcast (#9):
// capability advertisement, session gating, message validation & P2PKH derivation,
// UTXO schema & secret hygiene, PSET anti-spoofing, sighash policy, truthful terminal
// summaries, post-sign unapproved-input guard, and broadcast finalization/relay.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { makeStack, validateSignMessage } from '../src/stack.mjs';
import { startServer } from '../src/server.mjs';
import { terminalApprover } from '../src/approve.mjs';
import { btc, secp256k1, sha256 } from '../vendor/btc.js';
import { bytesToHex } from '../vendor/covenant.js';

const ORIGIN = 'https://sequentiatestnet.com';
const POLICY_ASSET = '6f0279e9ed041c3d710a9f57d0c02928416460c4b722ae3457a11eec381c526d';
const USD2 = '11'.repeat(32);
const TXID_A = 'aa'.repeat(32);
const TXID_B = 'bb'.repeat(32);
const TXID_C = 'cc'.repeat(32);
const TXID_FOREIGN = 'dd'.repeat(32);
const VALID_PSET = Buffer.from('pset\xffdummy-pset-payload-for-unit-tests').toString('base64');
const SIGNED_PSET = Buffer.from('pset\xffsigned-pset-payload-for-unit-tests').toString('base64');
const VALID_HEX = '020000000001' + '00'.repeat(40);

// Deterministic test keypair for real P2WPKH / P2PKH / recoverable signature tests.
const TEST_PRIV = Uint8Array.from({ length: 32 }, (_, i) => (i === 31 ? 7 : 0));
const TEST_PUB = secp256k1.getPublicKey(TEST_PRIV, true);
const TEST_PUB_HEX = bytesToHex(TEST_PUB);
const TEST_P2WPKH = btc.p2wpkh(TEST_PUB, btc.TEST_NETWORK);
const TEST_P2PKH = btc.p2pkh(TEST_PUB, btc.TEST_NETWORK);
const TEST_SPK_HEX = bytesToHex(TEST_P2WPKH.script);
const TEST_WIT_PROG = bytesToHex(TEST_P2PKH.hash);
const OTHER_PRIV = Uint8Array.from({ length: 32 }, (_, i) => (i === 31 ? 9 : 0));
const OTHER_PUB = secp256k1.getPublicKey(OTHER_PRIV, true);
const OTHER_ADDR = btc.p2wpkh(OTHER_PUB, btc.TEST_NETWORK).address;
const OTHER_SPK_HEX = bytesToHex(btc.p2wpkh(OTHER_PUB, btc.TEST_NETWORK).script);

function bitcoinSignedMessageHash(message) {
  const encodeVarStr = (s) => {
    const b = new TextEncoder().encode(s);
    const len = b.length < 0xfd
      ? Uint8Array.of(b.length)
      : Uint8Array.of(0xfd, b.length & 0xff, (b.length >> 8) & 0xff);
    const out = new Uint8Array(len.length + b.length);
    out.set(len, 0);
    out.set(b, len.length);
    return out;
  };
  const m = encodeVarStr('Bitcoin Signed Message:\n');
  const body = encodeVarStr(message);
  const buf = new Uint8Array(m.length + body.length);
  buf.set(m, 0);
  buf.set(body, m.length);
  return sha256(sha256(buf));
}

function makeRealBitcoinMessageSig(privKey, message) {
  const rec = secp256k1.sign(bitcoinSignedMessageHash(message), privKey, { format: 'recovered', prehash: false });
  const sig = new Uint8Array(65);
  sig[0] = 27 + rec[0] + 4;
  sig.set(rec.subarray(1), 1);
  return Buffer.from(sig).toString('base64');
}

function recoverPubkeyFromSig(message, sigB64) {
  const sig = Buffer.from(sigB64, 'base64');
  assert.equal(sig.length, 65);
  const recovered = new Uint8Array(65);
  recovered[0] = (sig[0] - 27) & 3;
  recovered.set(sig.subarray(1), 1);
  return secp256k1.Signature.fromBytes(recovered, 'recovered')
    .recoverPublicKey(bitcoinSignedMessageHash(message))
    .toBytes(true);
}

async function withRegistry(entries, fn) {
  const srv = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(entries));
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try { return await fn(`http://127.0.0.1:${srv.address().port}/index.minimal.json`); }
  finally { await new Promise((r) => srv.close(r)); }
}

function makeHarness({
  withCore = true,
  withBitcoin = false,
  registry = null,
  chain = 'test',
  utxos = [],
  tipHeight = 1000,
  addressInfoMap = null,
  onNcall = null,
  onWcall = null,
  onBtcNcall = null,
} = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sequentia-connect-msgpset-'));
  const input = new PassThrough();
  const output = new PassThrough();
  let shown = '';
  output.on('data', (d) => { shown += d; });
  const approver = terminalApprover({ input, output, timeoutMs: 2000 });
  const rpcCalls = [];

  const defaultAddrInfo = {
    [TEST_P2WPKH.address]: {
      address: TEST_P2WPKH.address,
      unconfidential: TEST_P2WPKH.address,
      scriptPubKey: TEST_SPK_HEX,
      ismine: true,
      iswitness: true,
      witness_version: 0,
      witness_program: TEST_WIT_PROG,
      isscript: false,
      pubkey: TEST_PUB_HEX,
    },
    [OTHER_ADDR]: {
      address: OTHER_ADDR,
      unconfidential: OTHER_ADDR,
      scriptPubKey: OTHER_SPK_HEX,
      ismine: false,
      iswitness: true,
      witness_version: 0,
      isscript: false,
    },
  };

  const core = withCore ? {
    async ncall(m, params = []) {
      rpcCalls.push({ kind: 'ncall', m, params });
      if (onNcall) {
        const res = await onNcall(m, params);
        if (res !== undefined) return res;
      }
      if (m === 'dumpassetlabels') return { tSEQ: POLICY_ASSET };
      if (m === 'getblockchaininfo') return { chain };
      if (m === 'getblockhash') return 'dd'.repeat(32);
      if (m === 'getblockcount') return tipHeight;
      throw new Error('unexpected core ncall ' + m);
    },
    async wcall(m, params = []) {
      rpcCalls.push({ kind: 'wcall', m, params });
      if (onWcall) {
        const res = await onWcall(m, params);
        if (res !== undefined) return res;
      }
      if (m === 'getnewaddress') return TEST_P2WPKH.address;
      if (m === 'getaddressinfo') {
        const a = params[0];
        const map = addressInfoMap || defaultAddrInfo;
        if (map[a]) return map[a];
        return { address: a, unconfidential: a, ismine: false };
      }
      if (m === 'listunspent') return typeof utxos === 'function' ? utxos() : utxos;
      if (m === 'signmessage') {
        const [addr, msg] = params;
        assert.equal(addr, TEST_P2PKH.address);
        return makeRealBitcoinMessageSig(TEST_PRIV, msg);
      }
      throw new Error('unexpected core wcall ' + m);
    },
  } : null;

  const bitcoin = withBitcoin ? {
    async ncall(m, params = []) {
      rpcCalls.push({ kind: 'btc_ncall', m, params });
      if (onBtcNcall) {
        const res = await onBtcNcall(m, params);
        if (res !== undefined) return res;
      }
      if (m === 'sendrawtransaction') return '99'.repeat(32);
      throw new Error('unexpected btc ncall ' + m);
    },
    async wcall(m) {
      if (m === 'getnewaddress') return 'tb1qbtcaddr';
      if (m === 'getbalances') return { mine: { trusted: '0.00000000', untrusted_pending: '0.00000000' } };
      throw new Error('unexpected btc wcall ' + m);
    },
  } : null;

  const stack = makeStack({
    cfg: { registry, mode: 'user' },
    core,
    bitcoin,
    lightning: [],
    leaves: null,
    approver,
    datadir: dir,
    version: 'test',
  });

  const ctx = { origin: ORIGIN, connected: true, grant: async (a) => a, emit: () => {} };
  const anonCtx = { origin: ORIGIN, connected: false, grant: async (a) => a, emit: () => {} };

  const nextPrompt = async (from = 0) => {
    for (let i = 0; i < 200 && !shown.slice(from).includes('Approve? Type yes or no: '); i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
    return shown.slice(from);
  };

  return {
    stack, ctx, anonCtx, rpcCalls, dir,
    shown: () => shown,
    say: (s) => input.write(s + '\n'),
    nextPrompt,
    close: () => { approver.close(); fs.rmSync(dir, { recursive: true, force: true }); },
  };
}

test('capabilities and session gating for signMessage, getUtxos, signPset, and broadcast', async () => {
  const h = makeHarness({ withCore: true });
  try {
    const caps = await h.stack.handle('getCapabilities', {}, h.anonCtx);
    for (const m of ['signMessage', 'getUtxos', 'signPset', 'broadcast']) {
      assert.ok(caps.methods.includes(m), `expected ${m} in capabilities.methods`);
    }
    for (const f of ['sign-message', 'pset-site-built', 'pset-sighash']) {
      assert.ok(caps.features.includes(f), `expected ${f} in capabilities.features`);
    }

    // All four methods fail closed when the origin is not connected.
    await assert.rejects(
      () => h.stack.handle('signMessage', { message: 'hello' }, h.anonCtx),
      (e) => e.code === 'no_session' && /this site is not connected; call connect first/.test(e.message),
    );
    await assert.rejects(
      () => h.stack.handle('getUtxos', {}, h.anonCtx),
      (e) => e.code === 'no_session' && /not connected/.test(e.message),
    );
    await assert.rejects(
      () => h.stack.handle('signPset', { pset: VALID_PSET }, h.anonCtx),
      (e) => e.code === 'no_session' && /not connected/.test(e.message),
    );
    await assert.rejects(
      () => h.stack.handle('broadcast', { hex: VALID_HEX }, h.anonCtx),
      (e) => e.code === 'no_session' && /not connected/.test(e.message),
    );
    assert.equal(h.shown(), '', 'unconnected requests never open a terminal prompt');
  } finally {
    h.close();
  }

  // Without Core (and without Bitcoin), none of these methods or features are advertised.
  const noCore = makeHarness({ withCore: false, withBitcoin: false });
  try {
    const caps = await noCore.stack.handle('getCapabilities', {}, noCore.anonCtx);
    for (const m of ['signMessage', 'getUtxos', 'signPset', 'broadcast']) {
      assert.equal(caps.methods.includes(m), false);
    }
    for (const f of ['sign-message', 'pset-site-built', 'pset-sighash']) {
      assert.equal(caps.features.includes(f), false);
    }
    await assert.rejects(() => noCore.stack.handle('signMessage', { message: 'hi' }, noCore.ctx), /does not serve signMessage/);
  } finally {
    noCore.close();
  }

  // With Bitcoin only (no Core), only broadcast is advertised.
  const btcOnly = makeHarness({ withCore: false, withBitcoin: true });
  try {
    const caps = await btcOnly.stack.handle('getCapabilities', {}, btcOnly.anonCtx);
    assert.equal(caps.methods.includes('broadcast'), true);
    assert.equal(caps.methods.includes('signMessage'), false);
    assert.equal(caps.methods.includes('getUtxos'), false);
    assert.equal(caps.methods.includes('signPset'), false);
  } finally {
    btcOnly.close();
  }
});

test('signMessage validates messages strictly, prompts with origin/address/message, signs via P2PKH, and rejects on denial', async () => {
  // Direct validation cases (ANSI, C0/C1, bidi, zero-width, line breaks, length).
  const badMessages = [
    undefined,
    null,
    123,
    '',
    '   ',
    'a'.repeat(1001),
    'line1\nline2',
    'line1\rline2',
    'tab\there',
    'ansi\x1b[2A\x1b[2Kspoof',
    'osc\x1b]0;title\x07text',
    'c1\x9b2Ktext',
    'bidi\u202ereversed',
    'isolate\u2066text\u2069',
    'zwsp\u200bhidden',
    'bom\ufeffprefix',
    'nul\x00byte',
    'del\x7fchar',
    'soft\u00adhyphen',
    'lone\ud800surrogate',
  ];
  for (const bad of badMessages) {
    assert.throws(
      () => validateSignMessage(bad),
      /message must be one line of text of at most 1000 characters/,
      `expected rejection for ${JSON.stringify(bad)}`,
    );
  }
  assert.equal(validateSignMessage('a'.repeat(1000)).length, 1000);
  assert.equal(validateSignMessage('Emissio link café 👍'), 'Emissio link café 👍');

  const h = makeHarness();
  try {
    // Validation runs before any terminal prompt or signmessage RPC call.
    await assert.rejects(
      () => h.stack.handle('signMessage', { message: 'bad\x1b[2Aline\n' }, h.ctx),
      /message must be one line of text of at most 1000 characters/,
    );
    assert.equal(h.shown(), '');

    // Denial refuses without calling Core's signmessage.
    const denyP = h.stack.handle('signMessage', { message: 'Emissio ABC-999' }, h.ctx);
    const prompt1 = await h.nextPrompt(0);
    assert.match(prompt1, /A site asks to sign a message/);
    assert.match(prompt1, /from https:\/\/sequentiatestnet\.com/);
    assert.match(prompt1, /This proves the wallet is yours\. It moves no coins\./);
    assert.ok(prompt1.includes(`Address: ${TEST_P2WPKH.address}`));
    assert.ok(prompt1.includes('Message: Emissio ABC-999'));
    const mark = h.shown().length;
    h.say('no');
    await assert.rejects(() => denyP, (e) => e.message === 'the user rejected the request' && e.code === 'rejected');
    assert.equal(h.rpcCalls.filter((c) => c.m === 'signmessage').length, 0);

    // Approval calls Core signmessage with P2PKH form of the key and returns tb1 address + recoverable signature.
    const okP = h.stack.handle('signMessage', { message: 'Emissio ABC-999' }, h.ctx);
    const prompt2 = await h.nextPrompt(mark);
    assert.ok(prompt2.includes('Message: Emissio ABC-999'));
    h.say('yes');
    const res = await okP;
    assert.equal(res.address, TEST_P2WPKH.address);
    assert.equal(typeof res.signature, 'string');

    // Verify that recovering the pubkey from the signature reproduces both P2PKH and tb1 addresses.
    const recoveredPub = recoverPubkeyFromSig('Emissio ABC-999', res.signature);
    assert.equal(bytesToHex(recoveredPub), TEST_PUB_HEX);
    assert.equal(btc.p2wpkh(recoveredPub, btc.TEST_NETWORK).address, res.address);
    assert.equal(btc.p2pkh(recoveredPub, btc.TEST_NETWORK).address, TEST_P2PKH.address);

    const signCalls = h.rpcCalls.filter((c) => c.m === 'signmessage');
    assert.equal(signCalls.length, 1);
    assert.deepEqual(signCalls[0].params, [TEST_P2PKH.address, 'Emissio ABC-999']);
  } finally {
    h.close();
  }
});

test('signMessage refuses mismatched key/address, Taproot addresses, and maps Core lock/key errors cleanly', async () => {
  // Mismatched witness_program vs pubkey.
  const mismatch = makeHarness({
    addressInfoMap: {
      [TEST_P2WPKH.address]: {
        address: TEST_P2WPKH.address,
        unconfidential: TEST_P2WPKH.address,
        scriptPubKey: TEST_SPK_HEX,
        ismine: true,
        iswitness: true,
        witness_version: 0,
        witness_program: '00'.repeat(20),
        pubkey: TEST_PUB_HEX,
      },
    },
  });
  try {
    await assert.rejects(
      () => mismatch.stack.handle('signMessage', { message: 'hello' }, mismatch.ctx),
      /does not match its address/,
    );
    assert.equal(mismatch.shown(), '');
  } finally {
    mismatch.close();
  }

  // Core wallet locked error (-13).
  const locked = makeHarness({
    onWcall(m) {
      if (m === 'signmessage') throw Object.assign(new Error('Please enter the wallet passphrase with walletpassphrase first'), { code: -13 });
    },
  });
  try {
    const p = locked.stack.handle('signMessage', { message: 'hello' }, locked.ctx);
    await locked.nextPrompt(0);
    locked.say('yes');
    await assert.rejects(() => p, /wallet is locked/);
  } finally {
    locked.close();
  }

  // Core private key not available (-4) on descriptor wallet without pkh descriptor.
  const noKey = makeHarness({
    onWcall(m) {
      if (m === 'signmessage') throw Object.assign(new Error('Private key not available'), { code: -4 });
    },
  });
  try {
    const p = noKey.stack.handle('signMessage', { message: 'hello' }, noKey.ctx);
    await noKey.nextPrompt(0);
    noKey.say('yes');
    await assert.rejects(() => p, /could not sign with the connected address key/);
  } finally {
    noKey.close();
  }
});

test('getUtxos maps Core listunspent to PROVIDER.md schema, tags confidential coins, filters by asset, and strips secrets', async () => {
  const h = makeHarness({
    tipHeight: 500,
    utxos: [
      {
        txid: TXID_A,
        vout: 0,
        address: TEST_P2WPKH.address,
        scriptPubKey: TEST_SPK_HEX,
        amount: '90071992.54740993', // > 2^53 atoms
        asset: POLICY_ASSET,
        amountblinder: '00'.repeat(32),
        assetblinder: '00'.repeat(32),
        confirmations: 10,
        spendable: true,
        solvable: true,
        desc: 'wpkh([deadbeef/84h/1h/0h/0/0]02...)',
        safe: true,
      },
      {
        txid: TXID_B,
        vout: 2,
        address: TEST_P2WPKH.address,
        scriptPubKey: TEST_SPK_HEX,
        amount: '12.34000000',
        asset: USD2,
        amountcommitment: '08' + '11'.repeat(32),
        assetcommitment: '0a' + '22'.repeat(32),
        amountblinder: 'ab'.repeat(32),
        assetblinder: 'cd'.repeat(32),
        confirmations: 0,
        spendable: true,
        solvable: true,
        redeemScript: 'secret',
        witnessScript: 'secret2',
        safe: true,
      },
      {
        txid: TXID_C,
        vout: 1,
        address: OTHER_ADDR,
        scriptPubKey: OTHER_SPK_HEX,
        amount: '5.00000000',
        asset: POLICY_ASSET,
        confirmations: 3,
        spendable: false, // watch-only: must be excluded
        solvable: false,
      },
    ],
  });

  try {
    const all = await h.stack.handle('getUtxos', {}, h.ctx);
    assert.equal(all.utxos.length, 2);

    assert.deepEqual(all.utxos[0], {
      txid: TXID_A,
      vout: 0,
      asset: POLICY_ASSET,
      value: '9007199254740993',
      scriptPubkey: TEST_SPK_HEX,
      address: TEST_P2WPKH.address,
      height: 491,
      explicit: true,
    });
    assert.deepEqual(all.utxos[1], {
      txid: TXID_B,
      vout: 2,
      asset: USD2,
      value: '1234000000',
      scriptPubkey: TEST_SPK_HEX,
      address: TEST_P2WPKH.address,
      height: null,
      explicit: false,
    });

    // Verify zero blinding secrets or descriptor metadata leaked.
    for (const u of all.utxos) {
      assert.deepEqual(Object.keys(u).sort(), ['address', 'asset', 'explicit', 'height', 'scriptPubkey', 'txid', 'value', 'vout']);
    }

    // Asset filter returns only matching asset.
    const filtered = await h.stack.handle('getUtxos', { asset: USD2.toUpperCase() }, h.ctx);
    assert.equal(filtered.utxos.length, 1);
    assert.equal(filtered.utxos[0].txid, TXID_B);

    // Invalid asset filter fails closed.
    await assert.rejects(() => h.stack.handle('getUtxos', { asset: 'BTC' }, h.ctx), /64-hex asset id/);
    await assert.rejects(() => h.stack.handle('getUtxos', { asset: 'zz'.repeat(32) }, h.ctx), /64-hex asset id/);
  } finally {
    h.close();
  }
});

test('signPset shows truthful summary (inputs, external outputs, change, net, fee), refuses on denial, and signs unfinalized without bip32derivs on approval', async () => {
  const walletUtxos = [
    {
      txid: TXID_A,
      vout: 0,
      address: TEST_P2WPKH.address,
      scriptPubKey: TEST_SPK_HEX,
      amount: '0.00001000', // 1000 atoms of USD2 -> 10 USD2 at precision 2
      asset: USD2,
      confirmations: 5,
      spendable: true,
    },
    {
      txid: TXID_B,
      vout: 1,
      address: TEST_P2WPKH.address,
      scriptPubKey: TEST_SPK_HEX,
      amount: '1.00000000', // 1 tSEQ
      asset: POLICY_ASSET,
      confirmations: 5,
      spendable: true,
    },
  ];

  // Pignus-style PSET v2: input 0 is a pre-finalized covenant input, input 1 & 2 are wallet inputs.
  const preDecoded = {
    psbt_version: 2,
    tx_version: 2,
    fallback_locktime: 0,
    inputs: [
      {
        previous_txid: TXID_FOREIGN,
        previous_vout: 0,
        sequence: 0xffffffff,
        final_scriptwitness: ['deadbeef', 'cafebabe'],
        witness_utxo: {
          asset: POLICY_ASSET,
          amount: '5.00000000',
          scriptPubKey: { hex: '5120' + '44'.repeat(32), type: 'witness_v1_taproot' },
        },
      },
      {
        previous_txid: TXID_A,
        previous_vout: 0,
        sequence: 0xffffffff,
        witness_utxo: {
          asset: USD2,
          amount: '0.00001000',
          scriptPubKey: { hex: TEST_SPK_HEX, address: TEST_P2WPKH.address, type: 'witness_v0_keyhash' },
        },
      },
      {
        previous_txid: TXID_B,
        previous_vout: 1,
        sequence: 0xffffffff,
        witness_utxo: {
          asset: POLICY_ASSET,
          amount: '1.00000000',
          scriptPubKey: { hex: TEST_SPK_HEX, address: TEST_P2WPKH.address, type: 'witness_v0_keyhash' },
        },
      },
    ],
    outputs: [
      {
        amount: '0.00000750', // 7.5 USD2 external payment
        asset: USD2,
        script: { hex: OTHER_SPK_HEX, address: OTHER_ADDR, type: 'witness_v0_keyhash' },
      },
      {
        amount: '0.00000250', // 2.5 USD2 change back to wallet
        asset: USD2,
        script: { hex: TEST_SPK_HEX, address: TEST_P2WPKH.address, type: 'witness_v0_keyhash' },
      },
      {
        amount: '5.99995000', // 5.99995 tSEQ returned to wallet (covenant payout + change)
        asset: POLICY_ASSET,
        script: { hex: TEST_SPK_HEX, address: TEST_P2WPKH.address, type: 'witness_v0_keyhash' },
      },
      {
        amount: '0.00005000', // 0.00005 tSEQ fee
        asset: POLICY_ASSET,
        script: { hex: '', type: 'fee' },
      },
    ],
  };

  const postDecoded = structuredClone(preDecoded);
  postDecoded.inputs[1].partial_signatures = { [TEST_PUB_HEX]: '30440220...' };
  postDecoded.inputs[2].partial_signatures = { [TEST_PUB_HEX]: '30450221...' };

  const processCalls = [];
  await withRegistry({ [USD2]: ['USD Two', 'USD2', 'issuer', 2] }, async (registry) => {
    const h = makeHarness({
      registry,
      utxos: walletUtxos,
      onNcall(m, params) {
        if (m === 'decodepsbt') {
          if (params[0] === VALID_PSET) return preDecoded;
          if (params[0] === SIGNED_PSET) return postDecoded;
          throw new Error('TX decode failed');
        }
      },
      onWcall(m, params) {
        if (m === 'walletprocesspsbt') {
          processCalls.push(params);
          return { psbt: SIGNED_PSET, complete: false };
        }
      },
    });
    try {
      // Denial refuses to call walletprocesspsbt.
      const denyP = h.stack.handle('signPset', { pset: VALID_PSET }, h.ctx);
      const prompt = await h.nextPrompt(0);
      assert.match(prompt, /A site asks you to sign a transaction/);
      assert.match(prompt, /from https:\/\/sequentiatestnet\.com/);
      assert.match(prompt, /Wallet coins spent \(2 of 3 inputs\): 10 USD2, 1 tSEQ/);
      assert.ok(prompt.includes(`External output: 7.5 USD2 -> ${OTHER_ADDR}`));
      assert.match(prompt, /Returned to your wallet \(change\/received\): 2\.5 USD2, 5\.99995 tSEQ/);
      assert.match(prompt, /You send \(net\): 7\.5 USD2/);
      assert.match(prompt, /You receive \(net\): 4\.99995 tSEQ/);
      assert.match(prompt, /Network fee: 0\.00005 tSEQ/);

      const mark = h.shown().length;
      h.say('no');
      await assert.rejects(() => denyP, (e) => e.message === 'the user rejected the request' && e.code === 'rejected');
      assert.equal(processCalls.length, 0);

      // Approval calls walletprocesspsbt with sign=true, sighash='ALL', bip32derivs=false, finalize=false.
      const okP = h.stack.handle('signPset', { pset: VALID_PSET }, h.ctx);
      await h.nextPrompt(mark);
      h.say('yes');
      const res = await okP;
      assert.deepEqual(res, { pset: SIGNED_PSET });
      assert.equal(processCalls.length, 1);
      assert.deepEqual(processCalls[0], [VALID_PSET, true, 'ALL', false, false]);
    } finally {
      h.close();
    }
  });
});

test('signPset rejects malformed PSETs, spoofed UTXOs, unlisted wallet inputs, issuances, disallowed sighashes, and post-sign unapproved input signatures', async () => {
  const walletUtxos = [
    {
      txid: TXID_A,
      vout: 0,
      address: TEST_P2WPKH.address,
      scriptPubKey: TEST_SPK_HEX,
      amount: '10.00000000',
      asset: POLICY_ASSET,
      confirmations: 2,
      spendable: true,
    },
  ];

  let nextDecode = null;
  let nextPostDecode = null;
  let processCalled = 0;

  const h = makeHarness({
    utxos: walletUtxos,
    onNcall(m, params) {
      if (m === 'decodepsbt') {
        if (params[0] === SIGNED_PSET) return nextPostDecode;
        if (!nextDecode) throw new Error('TX decode failed');
        return nextDecode;
      }
    },
    onWcall(m) {
      if (m === 'walletprocesspsbt') {
        processCalled++;
        return { psbt: SIGNED_PSET, complete: false };
      }
    },
  });

  try {
    // 1. Missing or non-base64 PSET.
    await assert.rejects(() => h.stack.handle('signPset', {}, h.ctx), /pset is required/);
    await assert.rejects(() => h.stack.handle('signPset', { pset: 'not base64!!!' }, h.ctx), /cannot read that transaction/);

    // 2. Core decodepsbt failure.
    nextDecode = null;
    await assert.rejects(() => h.stack.handle('signPset', { pset: VALID_PSET }, h.ctx), /cannot read that transaction/);

    // 3. No inputs belonging to this wallet.
    nextDecode = {
      psbt_version: 2,
      inputs: [{
        previous_txid: TXID_FOREIGN,
        previous_vout: 0,
        witness_utxo: { asset: POLICY_ASSET, amount: '1.00000000', scriptPubKey: { hex: OTHER_SPK_HEX, address: OTHER_ADDR } },
      }],
      outputs: [{ amount: '0.99990000', asset: POLICY_ASSET, script: { hex: OTHER_SPK_HEX, address: OTHER_ADDR } }],
    };
    await assert.rejects(() => h.stack.handle('signPset', { pset: VALID_PSET }, h.ctx), /holds none of the inputs/);

    // 4. Spoofed witness_utxo amount (PSET claims 0.001 tSEQ while wallet UTXO is 10 tSEQ).
    nextDecode = {
      psbt_version: 2,
      inputs: [{
        previous_txid: TXID_A,
        previous_vout: 0,
        witness_utxo: { asset: POLICY_ASSET, amount: '0.00100000', scriptPubKey: { hex: TEST_SPK_HEX, address: TEST_P2WPKH.address } },
      }],
      outputs: [{ amount: '0.00090000', asset: POLICY_ASSET, script: { hex: OTHER_SPK_HEX, address: OTHER_ADDR } }],
    };
    await assert.rejects(() => h.stack.handle('signPset', { pset: VALID_PSET }, h.ctx), /does not match the coin this wallet holds/);

    // 5. Unlisted wallet input (not in listunspent, but script belongs to our wallet).
    nextDecode = {
      psbt_version: 2,
      inputs: [
        {
          previous_txid: TXID_A,
          previous_vout: 0,
          witness_utxo: { asset: POLICY_ASSET, amount: '10.00000000', scriptPubKey: { hex: TEST_SPK_HEX, address: TEST_P2WPKH.address } },
        },
        {
          previous_txid: TXID_C,
          previous_vout: 0,
          witness_utxo: { asset: POLICY_ASSET, amount: '5.00000000', scriptPubKey: { hex: TEST_SPK_HEX, address: TEST_P2WPKH.address } },
        },
      ],
      outputs: [{ amount: '9.99990000', asset: POLICY_ASSET, script: { hex: OTHER_SPK_HEX, address: OTHER_ADDR } }],
    };
    await assert.rejects(() => h.stack.handle('signPset', { pset: VALID_PSET }, h.ctx), /does not hold unspent/);

    // 6. Issuance on wallet coin refused.
    nextDecode = {
      psbt_version: 2,
      inputs: [{
        previous_txid: TXID_A,
        previous_vout: 0,
        issuance_value: '100.00000000',
        witness_utxo: { asset: POLICY_ASSET, amount: '10.00000000', scriptPubKey: { hex: TEST_SPK_HEX, address: TEST_P2WPKH.address } },
      }],
      outputs: [{ amount: '9.99990000', asset: POLICY_ASSET, script: { hex: OTHER_SPK_HEX, address: OTHER_ADDR } }],
    };
    await assert.rejects(() => h.stack.handle('signPset', { pset: VALID_PSET }, h.ctx), /issuance or peg-in/);

    // 7. Confidential fee output refused.
    nextDecode = {
      psbt_version: 2,
      inputs: [{
        previous_txid: TXID_A,
        previous_vout: 0,
        witness_utxo: { asset: POLICY_ASSET, amount: '10.00000000', scriptPubKey: { hex: TEST_SPK_HEX, address: TEST_P2WPKH.address } },
      }],
      outputs: [
        { amount: '9.99990000', asset: POLICY_ASSET, script: { hex: OTHER_SPK_HEX, address: OTHER_ADDR } },
        { value_commitment: '08' + '11'.repeat(32), asset: POLICY_ASSET, script: { hex: '', type: 'fee' } },
      ],
    };
    await assert.rejects(() => h.stack.handle('signPset', { pset: VALID_PSET }, h.ctx), /fee output.*confidential/);

    // 8. Disallowed sighash types: NONE, RANGEPROOF, DEFAULT on segwit v0, undeclared SINGLE|ANYONECANPAY.
    for (const [sighash, allowSighash, re] of [
      ['NONE', null, /refusing to sign with sighash NONE/],
      ['NONE|ANYONECANPAY', 'single|anyonecanpay', /refusing to sign with sighash NONE/],
      ['ALL|RANGEPROOF', null, /refusing to sign with sighash ALL\|RANGEPROOF/],
      ['DEFAULT', null, /refusing sighash DEFAULT on a non-taproot input/],
      ['SINGLE|ANYONECANPAY', null, /allowSighash: 'single\|anyonecanpay'/],
    ]) {
      nextDecode = {
        psbt_version: 2,
        inputs: [{
          previous_txid: TXID_A,
          previous_vout: 0,
          sighash,
          witness_utxo: { asset: POLICY_ASSET, amount: '10.00000000', scriptPubKey: { hex: TEST_SPK_HEX, address: TEST_P2WPKH.address } },
        }],
        outputs: [{ amount: '9.99990000', asset: POLICY_ASSET, script: { hex: OTHER_SPK_HEX, address: OTHER_ADDR } }],
      };
      await assert.rejects(() => h.stack.handle('signPset', { pset: VALID_PSET, allowSighash }, h.ctx), re);
    }

    assert.equal(h.shown(), '', 'no prompt opened for any rejected PSET');
    assert.equal(processCalled, 0);

    // 9. Declared SINGLE|ANYONECANPAY succeeds with scope warning, AND post-sign guard catches unexpected signature on input 1.
    nextDecode = {
      psbt_version: 2,
      inputs: [
        {
          previous_txid: TXID_A,
          previous_vout: 0,
          sighash: 'SINGLE|ANYONECANPAY',
          witness_utxo: { asset: POLICY_ASSET, amount: '10.00000000', scriptPubKey: { hex: TEST_SPK_HEX, address: TEST_P2WPKH.address } },
        },
        {
          previous_txid: TXID_FOREIGN,
          previous_vout: 0,
          witness_utxo: { asset: POLICY_ASSET, amount: '2.00000000', scriptPubKey: { hex: OTHER_SPK_HEX, address: OTHER_ADDR } },
        },
      ],
      outputs: [
        { amount: '10.00000000', asset: POLICY_ASSET, script: { hex: TEST_SPK_HEX, address: TEST_P2WPKH.address } },
        { amount: '1.99990000', asset: POLICY_ASSET, script: { hex: OTHER_SPK_HEX, address: OTHER_ADDR } },
      ],
    };
    // Simulate Core unexpectedly signing unapproved input #1!
    nextPostDecode = structuredClone(nextDecode);
    nextPostDecode.inputs[0].partial_signatures = { [TEST_PUB_HEX]: '3044...' };
    nextPostDecode.inputs[1].partial_signatures = { [TEST_PUB_HEX]: '3045...UNEXPECTED' };

    const badSignP = h.stack.handle('signPset', { pset: VALID_PSET, allowSighash: 'single|anyonecanpay' }, h.ctx);
    const scopePrompt = await h.nextPrompt(0);
    assert.match(scopePrompt, /Signature scope \(input #0, SINGLE\|ANYONECANPAY\)/);
    assert.match(scopePrompt, /Network fee: not covered by your signature/);
    h.say('yes');
    await assert.rejects(() => badSignP, /signed an unapproved input; refusing to return signed PSET/);
  } finally {
    h.close();
  }
});

test('signPset counts pre-signed wallet inputs in spend/net totals with a warning and rejects pre-signed unlisted wallet inputs', async () => {
  const walletUtxos = [
    {
      txid: TXID_A,
      vout: 0,
      address: TEST_P2WPKH.address,
      scriptPubKey: TEST_SPK_HEX,
      amount: '10.00000000',
      asset: POLICY_ASSET,
      confirmations: 4,
      spendable: true,
    },
    {
      txid: TXID_B,
      vout: 0,
      address: TEST_P2WPKH.address,
      scriptPubKey: TEST_SPK_HEX,
      amount: '5.00000000',
      asset: POLICY_ASSET,
      confirmations: 4,
      spendable: true,
    },
  ];

  // Two-step attack: input #0 is our 10 tSEQ UTXO already finalized, input #1 is our 5 tSEQ UTXO unsigned.
  let activeDecode = {
    psbt_version: 2,
    inputs: [
      {
        previous_txid: TXID_A,
        previous_vout: 0,
        final_scriptwitness: ['30440220...', TEST_PUB_HEX],
        witness_utxo: { asset: POLICY_ASSET, amount: '10.00000000', scriptPubKey: { hex: TEST_SPK_HEX, address: TEST_P2WPKH.address } },
      },
      {
        previous_txid: TXID_B,
        previous_vout: 0,
        witness_utxo: { asset: POLICY_ASSET, amount: '5.00000000', scriptPubKey: { hex: TEST_SPK_HEX, address: TEST_P2WPKH.address } },
      },
    ],
    outputs: [
      { amount: '14.99990000', asset: POLICY_ASSET, script: { hex: OTHER_SPK_HEX, address: OTHER_ADDR } },
      { amount: '0.00010000', asset: POLICY_ASSET, script: { hex: '', type: 'fee' } },
    ],
  };

  const h = makeHarness({
    utxos: walletUtxos,
    onNcall(m) { if (m === 'decodepsbt') return activeDecode; },
  });
  try {
    const p = h.stack.handle('signPset', { pset: VALID_PSET }, h.ctx);
    const prompt = await h.nextPrompt(0);
    // Must show all 15 tSEQ (both inputs), NOT hide the pre-signed 10 tSEQ!
    assert.match(prompt, /Wallet coins spent \(2 inputs\): 15 tSEQ/);
    assert.match(prompt, /WARNING: input #0 \(10 tSEQ\) is already pre-signed for this wallet/);
    assert.match(prompt, /You send \(net\): 15 tSEQ/);
    h.say('no');
    await assert.rejects(() => p, /rejected/);

    // Pre-signed input NOT in listunspent whose script belongs to this wallet is refused before prompting.
    activeDecode = {
      psbt_version: 2,
      inputs: [
        {
          previous_txid: TXID_C,
          previous_vout: 0,
          final_scriptwitness: ['30440220...', TEST_PUB_HEX],
          witness_utxo: { asset: POLICY_ASSET, amount: '20.00000000', scriptPubKey: { hex: TEST_SPK_HEX, address: TEST_P2WPKH.address } },
        },
        {
          previous_txid: TXID_B,
          previous_vout: 0,
          witness_utxo: { asset: POLICY_ASSET, amount: '5.00000000', scriptPubKey: { hex: TEST_SPK_HEX, address: TEST_P2WPKH.address } },
        },
      ],
      outputs: [
        { amount: '24.99990000', asset: POLICY_ASSET, script: { hex: OTHER_SPK_HEX, address: OTHER_ADDR } },
        { amount: '0.00010000', asset: POLICY_ASSET, script: { hex: '', type: 'fee' } },
      ],
    };
    await assert.rejects(() => h.stack.handle('signPset', { pset: VALID_PSET }, h.ctx), /does not hold unspent/);
  } finally {
    h.close();
  }
});

test('signPset does not count confidential outputs to wallet as received and warns in prompt', async () => {
  const walletUtxos = [
    {
      txid: TXID_A,
      vout: 0,
      address: TEST_P2WPKH.address,
      scriptPubKey: TEST_SPK_HEX,
      amount: '5.00000000',
      asset: POLICY_ASSET,
      confirmations: 3,
      spendable: true,
    },
  ];
  const decoded = {
    psbt_version: 2,
    inputs: [{
      previous_txid: TXID_A,
      previous_vout: 0,
      witness_utxo: { asset: POLICY_ASSET, amount: '5.00000000', scriptPubKey: { hex: TEST_SPK_HEX, address: TEST_P2WPKH.address } },
    }],
    outputs: [
      {
        // Claims explicit amount beside value_commitment: commitment wins, must NOT count as received!
        amount: '4.99990000',
        asset: POLICY_ASSET,
        value_commitment: '08' + '55'.repeat(32),
        script: { hex: TEST_SPK_HEX, address: TEST_P2WPKH.address, type: 'witness_v0_keyhash' },
      },
      {
        amount: '0.00010000',
        asset: POLICY_ASSET,
        script: { hex: '', type: 'fee' },
      },
    ],
  };

  const h = makeHarness({
    utxos: walletUtxos,
    onNcall(m) { if (m === 'decodepsbt') return decoded; },
  });
  try {
    const p = h.stack.handle('signPset', { pset: VALID_PSET }, h.ctx);
    const prompt = await h.nextPrompt(0);
    assert.match(prompt, /You send \(net\): 5 tSEQ/, 'blinded output to wallet must not reduce net send');
    assert.match(prompt, /1 confidential output\(s\) to this wallet are not counted/);
    h.say('no');
    await assert.rejects(() => p, /rejected/);
  } finally {
    h.close();
  }
});

test('broadcast finalizes PSETs, relays raw hex on Sequentia and Bitcoin, validates inputs, and propagates Core errors cleanly', async () => {
  const sentSeq = [];
  const sentBtc = [];
  const h = makeHarness({
    withCore: true,
    withBitcoin: true,
    onNcall(m, params) {
      if (m === 'finalizepsbt') {
        if (params[0] === SIGNED_PSET) return { complete: true, hex: VALID_HEX };
        return { complete: false, psbt: params[0] };
      }
      if (m === 'sendrawtransaction') {
        if (params[0].startsWith('02000000dead')) {
          throw Object.assign(new Error('bad-txns-inputs-missingorspent\x1b[2A'), { code: -25 });
        }
        sentSeq.push(params[0]);
        return '12'.repeat(32);
      }
    },
    onBtcNcall(m, params) {
      if (m === 'sendrawtransaction') {
        sentBtc.push(params[0]);
        return '34'.repeat(32);
      }
    },
  });

  try {
    // Missing / conflicting / malformed parameters.
    await assert.rejects(() => h.stack.handle('broadcast', {}, h.ctx), /pset or hex is required/);
    await assert.rejects(() => h.stack.handle('broadcast', { pset: SIGNED_PSET, hex: VALID_HEX }, h.ctx), /either pset or hex/);
    await assert.rejects(() => h.stack.handle('broadcast', { hex: VALID_HEX, chain: 'ethereum' }, h.ctx), /chain must be/);
    await assert.rejects(() => h.stack.handle('broadcast', { hex: 'not-hex!' }, h.ctx), /valid raw transaction hex/);
    await assert.rejects(() => h.stack.handle('broadcast', { hex: 'abcd' }, h.ctx), /valid raw transaction hex/);
    await assert.rejects(() => h.stack.handle('broadcast', { hex: '020000000001000000000' }, h.ctx), /valid raw transaction hex/);
    await assert.rejects(() => h.stack.handle('broadcast', { pset: SIGNED_PSET, chain: 'bitcoin' }, h.ctx), /raw transaction hex, not a PSET/);

    // Incomplete PSET is rejected before sendrawtransaction.
    await assert.rejects(() => h.stack.handle('broadcast', { pset: VALID_PSET }, h.ctx), /not completely signed/);
    assert.equal(sentSeq.length, 0);

    // Complete PSET is finalized and sent silently (no terminal prompt).
    const rPset = await h.stack.handle('broadcast', { pset: SIGNED_PSET }, h.ctx);
    assert.deepEqual(rPset, { txid: '12'.repeat(32) });
    assert.deepEqual(sentSeq, [VALID_HEX]);

    // Raw hex on Sequentia.
    const rHex = await h.stack.handle('broadcast', { hex: VALID_HEX.toUpperCase() }, h.ctx);
    assert.deepEqual(rHex, { txid: '12'.repeat(32) });
    assert.equal(sentSeq.length, 2);

    // Raw hex on Bitcoin.
    const rBtc = await h.stack.handle('broadcast', { hex: VALID_HEX, chain: 'bitcoin' }, h.ctx);
    assert.deepEqual(rBtc, { txid: '34'.repeat(32) });
    assert.deepEqual(sentBtc, [VALID_HEX]);

    // Core sendrawtransaction error propagated cleanly (ANSI stripped).
    await assert.rejects(
      () => h.stack.handle('broadcast', { hex: '02000000dead' + '00'.repeat(40) }, h.ctx),
      (e) => e.message === 'bad-txns-inputs-missingorspent',
    );
    assert.equal(h.shown(), '', 'broadcast is silent and never opens a terminal prompt');
  } finally {
    h.close();
  }
});

test('HTTP server accepts PSET payloads larger than 64 KiB up to 512 KiB', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sequentia-connect-bigpset-'));
  const bigPset = Buffer.alloc(75 * 1024, 0x41).toString('base64'); // ~100 KiB JSON
  let seenLen = 0;
  const stack = {
    async handle(method, params, ctx) {
      if (method === 'connect') return ctx.grant({ address: 'tb1qtest' });
      if (!ctx.connected) throw Object.assign(new Error('not connected'), { code: 'no_session' });
      if (method === 'signPset') { seenLen = params.pset.length; return { pset: params.pset }; }
      throw new Error('unexpected');
    },
  };
  const port = await new Promise((r) => { const s = http.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => r(p)); }); });
  const srv = await startServer({ port, origins: [ORIGIN], stack, datadir: dir, version: 'test' });
  const reqJson = (body, headers = {}) => new Promise((resolve, reject) => {
    const r = http.request({
      host: '127.0.0.1', port, method: 'POST', path: '/v1/request',
      headers: { host: `127.0.0.1:${port}`, origin: ORIGIN, 'content-type': 'application/json', ...headers },
    }, (res) => {
      let d = ''; res.on('data', (c) => { d += c; }); res.on('end', () => resolve({ status: res.statusCode, json: JSON.parse(d) }));
    });
    r.on('error', reject);
    r.end(JSON.stringify(body));
  });
  try {
    const c = await reqJson({ method: 'connect' });
    const session = c.json.result.session;
    const ok = await reqJson({ method: 'signPset', params: { pset: bigPset } }, { 'x-sequentia-session': session });
    assert.equal(ok.status, 200);
    assert.equal(seenLen, bigPset.length);

    // Payloads > 512 KiB are still rejected with 400.
    const tooBig = await reqJson({ method: 'signPset', params: { pset: 'A'.repeat(520 * 1024) } }, { 'x-sequentia-session': session });
    assert.equal(tooBig.status, 400);
  } finally {
    await srv.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
