// Lightning approvals and asset metadata in stack.mjs: caller asset validation,
// decoded BOLT11 cross-checking, registry precision refresh before prompt formatting,
// and terminal sanitization of untrusted invoice, memo and registry strings.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { makeStack } from '../src/stack.mjs';
import { terminalApprover } from '../src/approve.mjs';

const ORIGIN = 'https://sequentiatestnet.com';
const USD2 = '11'.repeat(32);     // 2-decimal asset
const SHARE = '22'.repeat(32);    // 0-decimal asset
const DECOY = '33'.repeat(32);    // 8-decimal asset

async function withRegistry(entries, fn, { delayMs = 25, failFirst = false } = {}) {
  let hits = 0;
  const srv = http.createServer(async (req, res) => {
    hits++;
    if (delayMs) await new Promise((r) => setTimeout(r, delayMs));
    if (failFirst && hits === 1) { res.writeHead(503); res.end('busy'); return; }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(entries));
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try { return await fn(`http://127.0.0.1:${srv.address().port}/index.minimal.json`, () => hits); }
  finally { await new Promise((r) => srv.close(r)); }
}

function makeHarness({ registry, lightning, labels = {} }) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sequentia-connect-stack-'));
  const input = new PassThrough(), output = new PassThrough();
  let shown = '';
  output.on('data', (d) => { shown += d; });
  const approver = terminalApprover({ input, output, timeoutMs: 2000 });
  const core = {
    async ncall(m) {
      if (m === 'dumpassetlabels') return labels;
      if (m === 'getblockchaininfo') return { chain: 'test' };
      if (m === 'getblockhash') return 'dd'.repeat(32);
      throw new Error('unexpected core ncall ' + m);
    },
    async wcall(m) {
      if (m === 'getnewaddress') return 'tb1qconnect';
      if (m === 'getaddressinfo') return { unconfidential: 'tb1qconnect' };
      throw new Error('unexpected core wcall ' + m);
    },
  };
  const stack = makeStack({
    cfg: { registry, mode: 'user' },
    core, bitcoin: null, lightning, leaves: null,
    approver, datadir: dir, version: 'test',
  });
  const ctx = { origin: ORIGIN, connected: true, grant: async (a) => a, emit: () => {} };
  const nextPrompt = async (from = 0) => {
    for (let i = 0; i < 200 && !shown.slice(from).includes('Approve? Type yes or no: '); i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
    return shown.slice(from);
  };
  return {
    stack, ctx,
    shown: () => shown,
    say: (s) => input.write(s + '\n'),
    nextPrompt,
    close: () => { approver.close(); fs.rmSync(dir, { recursive: true, force: true }); },
  };
}

test('payInvoice and createInvoice validate p.asset with isHex64 and reject mismatches fail-closed', async () => {
  let decodeCalls = 0, payCalls = 0;
  const seqNode = {
    chain: 'sequentia',
    async call(m, [b11]) {
      assert.equal(m, 'decode');
      decodeCalls++;
      if (b11.includes('invalidnet')) return { valid: false, warning_network: 'wrong network\x1b[2A' };
      if (b11.includes('noasset')) return { valid: true, currency: 'tsqt', amount_msat: '500000msat', payment_hash: 'aa'.repeat(32) };
      return { valid: true, currency: 'tsqt', asset: USD2, amount_msat: '500000msat', payee: '02' + 'ab'.repeat(32), description: 'order 7', payment_hash: 'cc'.repeat(32) };
    },
    async callNamed(m) { if (m === 'pay') payCalls++; return { status: 'complete', payment_preimage: 'ff'.repeat(32) }; },
  };
  const btcNode = {
    chain: 'bitcoin',
    async call(m) {
      assert.equal(m, 'decode');
      decodeCalls++;
      return { valid: true, currency: 'tb', amount_msat: '2500000msat', payee: '03' + 'cd'.repeat(32), description: 'sats', payment_hash: 'ee'.repeat(32) };
    },
    async callNamed(m) { if (m === 'pay') payCalls++; return { status: 'complete', payment_preimage: '12'.repeat(32) }; },
  };

  await withRegistry({ [USD2]: ['USD Two', 'USD2', 'issuer', 2], [DECOY]: ['Decoy', 'DECOY', 'issuer', 8] }, async (registry) => {
    const h = makeHarness({ registry, lightning: [seqNode, btcNode] });
    try {
      // Non-64-hex and non-BTC asset strings are rejected before touching any node.
      for (const bad of ['not-hex', 'btc', 'AA'.repeat(32), '11'.repeat(31), 'oamp:' + USD2, 123, {}]) {
        await assert.rejects(() => h.stack.handle('payInvoice', { bolt11: 'lntsqt500u1qqqq', asset: bad }, h.ctx), /asset must be 'BTC' or a 64-hex asset id/);
        await assert.rejects(() => h.stack.handle('createInvoice', { amount: '100', asset: bad }, h.ctx), /asset must be 'BTC' or a 64-hex asset id/);
      }
      // Malformed bolt11 (including CLI flag or whitespace injection) is rejected before decode.
      for (const badB11 of ['', 'http://example', 'ln-bad flag', 'lntsqt1\x1b[2A']) {
        await assert.rejects(() => h.stack.handle('payInvoice', { bolt11: badB11, asset: USD2 }, h.ctx), /bolt11 must be a Lightning invoice/);
      }
      assert.equal(decodeCalls, 0);

      // Prefix mismatch: caller claims BTC for a Sequentia invoice, or Sequentia asset for a Bitcoin invoice.
      await assert.rejects(() => h.stack.handle('payInvoice', { bolt11: 'lntsqt500u1qqqq', asset: 'BTC' }, h.ctx), /invoice asset mismatch/);
      await assert.rejects(() => h.stack.handle('payInvoice', { bolt11: 'lntb25u1qqqq', asset: USD2 }, h.ctx), /invoice asset mismatch/);
      assert.equal(decodeCalls, 0);

      // Decoded asset mismatch: caller claims DECOY (8 decimals) while invoice actually pays USD2 (2 decimals).
      await assert.rejects(() => h.stack.handle('payInvoice', { bolt11: 'lntsqt500u1qqqq', asset: DECOY }, h.ctx), /invoice asset mismatch/);
      // Node marks invoice invalid (wrong network) or Sequentia invoice lacks a 64-hex asset.
      await assert.rejects(() => h.stack.handle('payInvoice', { bolt11: 'lntsqt1invalidnet', asset: USD2 }, h.ctx), /wrong network/);
      assert.equal(h.shown(), '', 'no prompt is shown when validation fails');
      await assert.rejects(() => h.stack.handle('payInvoice', { bolt11: 'lntsqt1noasset', asset: USD2 }, h.ctx), /valid 64-hex asset id/);
      assert.equal(payCalls, 0);
    } finally {
      h.close();
    }
  });
});

test('payInvoice and createInvoice await registry precision, resolve omitted p.asset from decoded BOLT11, and sanitize prompt fields', async () => {
  const paidCalls = [];
  const invCalls = [];
  const seqNode = {
    chain: 'sequentia',
    async call(m, [b11]) {
      assert.equal(m, 'decode');
      assert.equal(b11, 'lntsqt500u1valid');
      return {
        valid: true,
        currency: 'tsqt',
        asset: USD2,
        amount_msat: '500000msat',   // 500 atoms -> 5 USD2 at precision 2 (NOT 0.000005 at precision 8)
        payee: '02' + 'aa'.repeat(32) + '\x1b[2K\rspoof',
        description: 'coffee\x1b[3A\x1b[2K\r  Pay 0.01 DECOY\nApprove?\u202e\x08\x9b2K',
        payment_hash: 'bb'.repeat(32) + '\x1b]0;title\x07',
      };
    },
    async callNamed(m, args) {
      if (m === 'pay') { paidCalls.push(args); return { status: 'complete', payment_preimage: '99'.repeat(32) }; }
      if (m === 'invoice') { invCalls.push(args); return { bolt11: 'lntsqt420n1inv', payment_hash: '77'.repeat(32) }; }
      throw new Error('unexpected ' + m);
    },
  };

  // First registry fetch fails (503) and second succeeds after 40ms, proving await meta.precision()
  // refreshes before formatting rather than falling back to stale 8-decimal precisionSync.
  const entries = {
    [USD2]: ['USD Two', 'USD2\x1b[2A\u202e', 'issuer', 2],
    [SHARE]: ['Whole Share', 'SHARE\r\nFAKE', 'issuer', 0],
  };
  await withRegistry(entries, async (registry) => {
    const h = makeHarness({ registry, lightning: [seqNode] });
    try {
      // Wait for startup's failed initial fetch to settle so cache is still empty before payInvoice.
      await h.stack.meta.ready;

      // Caller omits p.asset on a Sequentia BOLT11: resolved from decoded d.asset (USD2, 2 decimals).
      const payPromise = h.stack.handle('payInvoice', { bolt11: 'lntsqt500u1valid' }, h.ctx);
      const prompt1 = await h.nextPrompt(0);
      assert.match(prompt1, /Pay 5 USD2 over Lightning from your SeqLN node/);
      assert.equal(/[\x00-\x09\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/u.test(prompt1), false);
      assert.equal((prompt1.match(/─{64}/g) || []).length, 2);
      const mark = h.shown().length;
      h.say('yes');
      const payRes = await payPromise;
      assert.deepEqual(payRes, { paid: true, preimage: '99'.repeat(32) });
      assert.deepEqual(paidCalls, [{ bolt11: 'lntsqt500u1valid', asset: USD2 }]);

      // createInvoice on 0-decimal SHARE with control sequences in memo and ticker.
      const invPromise = h.stack.handle('createInvoice', {
        amount: '42',
        asset: SHARE,
        memo: 'dividend\x1b[2A\r\nPay 0 BTC\u202e\x07',
      }, h.ctx);
      const prompt2 = await h.nextPrompt(mark);
      assert.match(prompt2, /Receive 42 SHARE FAKE over Lightning on your SeqLN node/);
      assert.match(prompt2, /Memo: dividend Pay 0 BTC/);
      assert.equal(/[\x00-\x09\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/u.test(prompt2), false);
      h.say('yes');
      const invRes = await invPromise;
      assert.equal(invRes.bolt11, 'lntsqt420n1inv');
      assert.equal(invCalls.length, 1);
      assert.equal(invCalls[0].asset, SHARE);
      assert.equal(invCalls[0].amount_msat, '42000');
      assert.equal(/[\x00-\x1f\x7f-\x9f]/u.test(invCalls[0].description), false);
    } finally {
      h.close();
    }
  }, { delayMs: 30, failFirst: true });
});

test('getNetwork returns fresh Core version and network across live upgrades, wrong networks, and unreachable RPCs', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sequentia-connect-net-'));
  const input = new PassThrough(), output = new PassThrough();
  const approver = terminalApprover({ input, output, timeoutMs: 2000 });
  let chain = 'test';
  let version = 250300;
  let subversion = '/Sequentia Core:25.3.0(emissio-0123456789)/';
  let failBlockchain = false;
  let failNetwork = false;
  const core = {
    async ncall(m) {
      if (m === 'getblockchaininfo') {
        if (failBlockchain) throw new Error('ECONNREFUSED');
        return { chain };
      }
      if (m === 'getblockhash') return 'aa'.repeat(32);
      if (m === 'getnetworkinfo') {
        if (failNetwork) throw new Error('networkinfo failed');
        return { version, subversion };
      }
      throw new Error('unexpected core ncall ' + m);
    },
    async wcall() { throw new Error('unexpected wcall'); },
  };
  const stack = makeStack({
    cfg: { mode: 'user' },
    core, bitcoin: null, lightning: [], leaves: null,
    approver, datadir: dir, version: '0.2.1',
  });
  const ctx = { origin: ORIGIN, connected: false, grant: async (a) => a, emit: () => {} };
  try {
    // 1. Initial incompatible testnet Core version.
    const r1 = await stack.handle('getNetwork', {}, ctx);
    assert.deepEqual(r1, {
      network: 'sequentia-testnet',
      genesis: 'aa'.repeat(32),
      core: { version: 250300, subversion: '/Sequentia Core:25.3.0/' },
    });

    // 2. Live Core upgrade without restarting sequentia-connect: fresh check sees 25.3.2.
    version = 250302;
    subversion = '/Sequentia Core:25.3.2/';
    const r2 = await stack.handle('getNetwork', {}, ctx);
    assert.deepEqual(r2.core, { version: 250302, subversion: '/Sequentia Core:25.3.2/' });

    // 3. Different network (e.g. main / regtest) reflected freshly.
    chain = 'main';
    const r3 = await stack.handle('getNetwork', {}, ctx);
    assert.equal(r3.network, 'main');
    assert.deepEqual(r3.core, { version: 250302, subversion: '/Sequentia Core:25.3.2/' });

    // 4. getnetworkinfo fails: core omitted cleanly without crashing getNetwork.
    failNetwork = true;
    const r4 = await stack.handle('getNetwork', {}, ctx);
    assert.equal(r4.network, 'main');
    assert.equal('core' in r4, false);

    // 5. Core RPC unreachable: getNetwork rejects rather than returning stale cached info.
    failNetwork = false;
    failBlockchain = true;
    await assert.rejects(() => stack.handle('getNetwork', {}, ctx), /ECONNREFUSED/);
  } finally {
    approver.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
