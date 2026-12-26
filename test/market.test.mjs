// Resting limit orders in market.mjs: exact decimal formatting above 2^53 - 1 atoms
// (funding + postExisting agreement) and real cancelOrder covenant refund recovery
// signed from maker.seed after expiry.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { market, buildRefundTx, resolveDisplayOrientation, formatInvertedPrice } from '../src/market.mjs';
import { assetMeta } from '../src/stack.mjs';
import { terminalApprover } from '../src/approve.mjs';
import { atomsToDecimalString, amountToAtoms } from '../src/rpc.mjs';
import { schnorr } from '../vendor/btc.js';
import { hexToBytes, bytesToHex, leafHash, deriveTaptree, deriveLegacyTaptree, NUMS } from '../vendor/covenant.js';
import { verifyOffer } from '../vendor/seqob.js';

const ORIGIN = 'https://sequentiatestnet.com';
const BASE = 'aa'.repeat(31) + '01';
const QUOTE = 'bb'.repeat(31) + '02';
const GENESIS = 'dd'.repeat(31) + '05';
const MAKER_PROG = '11'.repeat(32);

function makeStandInEnv({
  initialMedian = 1_700_000_000,
  held = 100_000_000_000_000_000n,
  assetLabels = { XBIG: BASE, YUSD: QUOTE },
  offers = [],
  registryIdx = null,
} = {}) {
  let medianTime = initialMedian;
  let confirmations = 0;
  const sentToAddress = [];
  const broadcasted = [];
  const rawTxs = new Map();
  const utxos = new Map();
  const postedOffers = [];
  const cancelledOffers = [];
  let fills = [];
  let currentOffers = offers;
  const feeRates = Object.fromEntries(Object.values(assetLabels).map((h) => [h, 100000000]));

  const relaySrv = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : null;
    const send = (code, obj) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); };
    if (req.method === 'GET' && req.url === '/registry.json') return send(200, registryIdx || {});
    if (req.method === 'GET' && /\/orderbook$/.test(req.url)) {
      const m = /^\/v1\/market\/([^/]+)\/([^/]+)\/orderbook$/.exec(req.url);
      const matched = m
        ? currentOffers.filter((o) => o.pair && o.pair.base_asset === m[1] && o.pair.quote_asset === m[2])
        : currentOffers;
      return send(200, { offers: matched, statuses: [] });
    }
    if (req.method === 'GET' && /\/fills/.test(req.url)) return send(200, { fills });
    if (req.method === 'POST' && req.url === '/v1/offers') { postedOffers.push(body); return send(200, { ok: true }); }
    if (req.method === 'POST' && req.url === '/v1/offers/cancel') { cancelledOffers.push(body); return send(200, { ok: true }); }
    send(404, { error: 'not found' });
  });

  const core = {
    wallet: 'trading',
    async call(method, params) {
      if (method === 'sendtoaddress') {
        sentToAddress.push(params);
        assert.equal(typeof params.amount, 'string', 'sendtoaddress amount must be an exact decimal string, never a rounded float');
        const txid = crypto.createHash('sha256').update('fund:' + sentToAddress.length + ':' + params.amount).digest('hex');
        const spkHex = params.address.slice('addr:'.length);
        const tx = {
          txid,
          vout: [
            { value: params.amount, asset: params.assetlabel, scriptPubKey: { hex: spkHex } },
            { value: '0.00001000', asset: params.fee_asset_label, scriptPubKey: { hex: '' } },
          ],
        };
        rawTxs.set(txid, tx);
        utxos.set(`${txid}:0`, { confirmations: 1, value: params.amount, asset: params.assetlabel, scriptPubKey: { hex: spkHex } });
        return txid;
      }
      throw new Error('unexpected core.call ' + method);
    },
    async wcall(method, params = []) {
      if (method === 'listunspent') {
        const asset = params[4] && params[4].asset;
        return [{ txid: 'ff'.repeat(32), vout: 0, asset, amount: atomsToDecimalString(held), spendable: true }];
      }
      if (method === 'getnewaddress') return 'tb1p' + 'c'.repeat(58);
      if (method === 'getaddressinfo') return { witness_version: 1, witness_program: MAKER_PROG, scriptPubKey: '5120' + MAKER_PROG };
      if (method === 'getrawtransaction') return rawTxs.get(params[0]) || null;
      if (method === 'gettransaction') return { confirmations };
      throw new Error('unexpected core.wcall ' + method);
    },
    async ncall(method, params = []) {
      if (method === 'dumpassetlabels') return assetLabels;
      if (method === 'getfeeexchangerates') return feeRates;
      if (method === 'getnetworkinfo') return { relayfee: '0.00001000' };
      if (method === 'getblockchaininfo') return { chain: 'test', blocks: 500, mediantime: medianTime };
      if (method === 'getblockhash') return GENESIS;
      if (method === 'decodescript') return { address: 'addr:' + params[0] };
      if (method === 'getrawtransaction') return rawTxs.get(params[0]);
      if (method === 'gettxout') return utxos.get(`${params[0]}:${params[1]}`) || null;
      if (method === 'scantxoutset') {
        const desc = Array.isArray(params[1]) ? String(params[1][0] || '') : '';
        const m = /^raw\(([0-9a-fA-F]+)\)$/.exec(desc);
        const wantSpk = m ? m[1].toLowerCase() : '';
        const unspents = [];
        for (const [op, u] of utxos.entries()) {
          if (u && u.scriptPubKey && String(u.scriptPubKey.hex || '').toLowerCase() === wantSpk) {
            const [txid, vout] = op.split(':');
            unspents.push({ txid, vout: Number(vout), scriptPubKey: u.scriptPubKey.hex, amount: u.value, asset: u.asset });
          }
        }
        return { success: true, unspents };
      }
      if (method === 'sendrawtransaction') {
        const rawHex = params[0];
        const txid = crypto.createHash('sha256').update(Buffer.from(rawHex, 'hex')).digest('hex');
        broadcasted.push({ txid, rawHex });
        return txid;
      }
      throw new Error('unexpected core.ncall ' + method);
    },
  };

  return {
    core, relaySrv, sentToAddress, broadcasted, rawTxs, utxos, postedOffers, cancelledOffers,
    setMedianTime: (t) => { medianTime = t; },
    setConfirmations: (c) => { confirmations = c; },
    setFills: (f) => { fills = f; },
    setOffers: (o) => { currentOffers = o; },
  };
}

// Parses a 1-input 2-output explicit Elements refund transaction built by buildRefundTx.
function parseRefundRaw(rawHex) {
  const b = Buffer.from(rawHex, 'hex');
  let p = 0;
  const u32 = () => { const v = b.readUInt32LE(p); p += 4; return v; };
  const cs = () => {
    const f = b[p++];
    if (f < 0xfd) return f;
    if (f === 0xfd) { const v = b.readUInt16LE(p); p += 2; return v; }
    const v = b.readUInt32LE(p); p += 4; return v;
  };
  const vb = () => { const n = cs(); const s = b.subarray(p, p + n); p += n; return Uint8Array.from(s); };
  const version = u32();
  const flag = b[p++];
  const nin = cs();
  assert.equal(nin, 1);
  const prevTxid = Buffer.from(b.subarray(p, p + 32)).reverse().toString('hex'); p += 32;
  const prevVout = u32();
  const scriptSig = vb();
  const sequence = u32();
  const nout = cs();
  const outs = [];
  for (let i = 0; i < nout; i++) {
    assert.equal(b[p++], 1, 'explicit asset');
    const asset = Buffer.from(b.subarray(p, p + 32)).reverse().toString('hex'); p += 32;
    assert.equal(b[p++], 1, 'explicit value');
    let val = 0n;
    for (let j = 0; j < 8; j++) val = (val << 8n) | BigInt(b[p++]);
    assert.equal(b[p++], 0, 'null nonce');
    const script = bytesToHex(vb());
    outs.push({ asset, value: val, script });
  }
  const lockTime = u32();
  assert.equal(flag, 1);
  assert.equal(b[p++], 0); assert.equal(b[p++], 0); // issuance rangeproofs
  const witCount = cs();
  const witness = [];
  for (let i = 0; i < witCount; i++) witness.push(vb());
  assert.equal(b[p++], 0); // pegin witness
  for (let i = 0; i < nout; i++) { assert.equal(b[p++], 0); assert.equal(b[p++], 0); }
  assert.equal(p, b.length, 'no trailing bytes');
  return { version, prevTxid, prevVout, scriptSig, sequence, outs, lockTime, witness };
}

test('resting order > 2^53 - 1 atoms keeps exact precision through funding, postExisting and cancelOrder refund', async () => {
  const env = makeStandInEnv();
  await new Promise((r) => env.relaySrv.listen(0, '127.0.0.1', r));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sequentia-connect-mkt-'));
  const input = new PassThrough(), output = new PassThrough();
  let shown = '';
  output.on('data', (d) => { shown += d; });
  const approver = terminalApprover({ input, output, timeoutMs: 2000 });
  const answerNext = async (from, yes) => {
    for (let i = 0; i < 200 && !shown.slice(from).includes('Approve? Type yes or no: '); i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
    const chunk = shown.slice(from);
    input.write((yes ? 'yes' : 'no') + '\n');
    return chunk;
  };
  try {
    const relay = `http://127.0.0.1:${env.relaySrv.address().port}`;
    const meta = assetMeta({ core: env.core });
    await meta.ready;
    const mkt = market({ core: env.core, relay, seqobCli: '/bin/false', datadir: dir, meta });
    const ctx = { origin: ORIGIN };

    // 2^53 + 1 atoms (90,071,992.54740993): float Number() would round this to .54740994!
    const hugeAtoms = 9007199254740993n;
    const placeP = mkt.placeOrder({
      type: 'limit', base: BASE, quote: QUOTE, side: 'sell',
      amount: hugeAtoms.toString(), price: '200000000', post_only: true, take_back_after: 3600,
    }, ctx, approver);
    const placePrompt = await answerNext(0, true);
    assert.match(placePrompt, /Sell 90071992\.54740993 XBIG/);
    const placed = await placeP;
    assert.equal(placed.order_error, null);
    assert.ok(placed.order);
    assert.equal(env.sentToAddress.length, 1);
    assert.equal(env.sentToAddress[0].amount, '90071992.54740993');
    assert.equal(amountToAtoms(env.sentToAddress[0].amount), hugeAtoms);

    // Once confirmed, progress() runs postExisting and verifies exact atom equality with the chain output.
    env.setConfirmations(1);
    await mkt.progress();
    assert.equal(env.postedOffers.length, 1, 'postExisting accepted the exact >2^53 funded output');
    assert.equal(env.postedOffers[0].offer_amount, hugeAtoms.toString());

    // Pre-expiry and exact-boundary medianTime === expiry (BIP 113 requires strictly greater) must refuse.
    const expiry = 1_700_000_000 + 3600;
    let view = await mkt.getOrders(ctx);
    assert.equal(view.orders[0].can_take_back, false);
    assert.equal(view.orders[0].state, 'open');

    env.setMedianTime(expiry);
    view = await mkt.getOrders(ctx);
    assert.equal(view.orders[0].can_take_back, false, 'medianTime === expiry is still locked under BIP 113');
    await assert.rejects(() => mkt.cancelOrder({ order: placed.order }, ctx, approver), /can be taken back from .* UTC; until then it stays on the book/);

    // Other site cannot see or cancel this site's order.
    await assert.rejects(() => mkt.cancelOrder({ order: placed.order }, { origin: 'https://other.example' }, approver), /no such order of this site/);

    // Advance medianTime past expiry (expiry + 1): order becomes reclaimable.
    env.setMedianTime(expiry + 1);
    view = await mkt.getOrders(ctx);
    assert.equal(view.orders[0].can_take_back, true);
    assert.equal(view.orders[0].note, 'its time has run out');

    // Refusing in the terminal broadcasts nothing.
    let mark = shown.length;
    const refuseP = mkt.cancelOrder({ order: placed.order }, ctx, approver);
    const refusePrompt = await answerNext(mark, false);
    assert.match(refusePrompt, /Take back 90071992\.54740993 XBIG/);
    await assert.rejects(() => refuseP, /the user rejected the request/);
    assert.equal(env.broadcasted.length, 0);

    // Approving signs with the derived refund key from maker.seed, broadcasts, and delists on the relay.
    mark = shown.length;
    const cancelP = mkt.cancelOrder({ order: placed.order }, ctx, approver);
    await answerNext(mark, true);
    const cancelled = await cancelP;
    assert.equal(cancelled.order, placed.order);
    assert.equal(env.broadcasted.length, 1);
    assert.equal(cancelled.txid, env.broadcasted[0].txid);
    assert.equal(env.cancelledOffers.length, 1);
    assert.equal(env.cancelledOffers[0].offer_id, placed.order);

    // Inspect and cryptographically verify the broadcast raw Elements Tapscript refund transaction.
    const parsed = parseRefundRaw(env.broadcasted[0].rawHex);
    assert.equal(parsed.version, 2);
    assert.equal(parsed.sequence, 0xfffffffe);
    assert.equal(parsed.lockTime, expiry);
    assert.equal(parsed.outs.length, 2);
    assert.equal(parsed.outs[0].asset, BASE);
    assert.equal(parsed.outs[1].asset, BASE);
    assert.equal(parsed.outs[0].script, '5120' + MAKER_PROG);
    assert.equal(parsed.outs[1].script, '');
    assert.equal(parsed.outs[0].value + parsed.outs[1].value, hugeAtoms);
    assert.equal(parsed.witness.length, 3);
    assert.equal(parsed.witness[0].length, 64);

    // Verify Schnorr signature against the refund key derived from maker.seed.
    const seed = fs.readFileSync(path.join(dir, 'maker.seed'), 'utf8').trim();
    const refundPriv = crypto.createHash('sha256').update(`sequentia-connect/refund/${seed}/${placed.order}`).digest();
    const stored = JSON.parse(fs.readFileSync(path.join(dir, 'orders.json'), 'utf8')).orders[0];
    const rev = (h) => h.match(/../g).reverse().join('');
    const rebuilt = buildRefundTx({
      order: {
        assetA: rev(BASE), assetB: rev(QUOTE),
        rateNum: BigInt(stored.rate_num), rateDen: BigInt(stored.rate_den), minLot: BigInt(stored.min_lot),
        expiryLocktime: stored.expiry, makerProg: stored.maker_prog, makerVer: 1, makerX: stored.maker_x,
      },
      txid: stored.txid, vout: stored.vout, lockedAtoms: hugeAtoms, feeAtoms: parsed.outs[1].value,
      destSpkHex: '5120' + MAKER_PROG, genesisHex: GENESIS, refundPriv,
    });
    assert.equal(schnorr.verify(parsed.witness[0], hexToBytes(rebuilt.sighash), hexToBytes(stored.maker_x)), true);
    assert.deepEqual(parsed.witness[2].subarray(1, 33), NUMS, 'control block commits to NUMS internal key');
    assert.equal(parsed.witness[2].length, 65, 'control block carries leaf version/parity + NUMS + fill sibling hash');
    assert.ok(leafHash(parsed.witness[1]).length === 32);

    // Post-withdrawal state and idempotence refusal.
    view = await mkt.getOrders(ctx);
    assert.equal(view.orders[0].state, 'withdrawn');
    assert.equal(view.orders[0].can_take_back, false);
    assert.equal(view.orders[0].withdrawn_txid, cancelled.txid);
    await assert.rejects(() => mkt.cancelOrder({ order: placed.order }, ctx, approver), /taken back already/);
  } finally {
    approver.close();
    await new Promise((r) => env.relaySrv.close(r));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('cancelOrder follows partial-fill remainder outpoints and refuses spent or dust remainders fail-closed', async () => {
  const env = makeStandInEnv();
  await new Promise((r) => env.relaySrv.listen(0, '127.0.0.1', r));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sequentia-connect-part-'));
  const input = new PassThrough(), output = new PassThrough();
  let shown = '';
  output.on('data', (d) => { shown += d; });
  const approver = terminalApprover({ input, output, timeoutMs: 2000 });
  const answerNext = async (from) => {
    for (let i = 0; i < 200 && !shown.slice(from).includes('Approve? Type yes or no: '); i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
    input.write('yes\n');
    return shown.slice(from);
  };
  try {
    const relay = `http://127.0.0.1:${env.relaySrv.address().port}`;
    const meta = assetMeta({ core: env.core });
    await meta.ready;
    const mkt = market({ core: env.core, relay, seqobCli: '/bin/false', datadir: dir, meta });
    const ctx = { origin: ORIGIN };

    const placeP = mkt.placeOrder({
      type: 'limit', base: BASE, quote: QUOTE, side: 'sell',
      amount: '1000000000', price: '200000000', post_only: true, take_back_after: 3600,
    }, ctx, approver);
    await answerNext(0);
    const placed = await placeP;
    const rec = JSON.parse(fs.readFileSync(path.join(dir, 'orders.json'), 'utf8')).orders[0];

    // Simulate a 4-unit partial fill spending rec.txid:0 and resting 6 units at fillTxid:1.
    const fillTxid = 'cc'.repeat(32);
    env.utxos.delete(`${rec.txid}:${rec.vout}`);
    env.utxos.set(`${fillTxid}:1`, {
      confirmations: 2, value: '6.00000000', asset: BASE, scriptPubKey: { hex: rec.spk },
    });
    env.setFills([{
      offer_id: rec.offer_id, maker_pubkey: rec.maker_pubkey,
      txid: fillTxid, spent: `${rec.txid}:${rec.vout}`,
      filled: '400000000', remainder: '600000000',
      credit: { value: '800000000' }, rest: { vout: 1 }, state: 'final', height: 501,
    }]);
    env.setMedianTime(rec.expiry + 10);

    // If remainder is worth less than the fee, refuse before prompting.
    env.utxos.set(`${fillTxid}:1`, { confirmations: 2, value: '0.00000010', asset: BASE, scriptPubKey: { hex: rec.spk } });
    const beforeDust = shown.length;
    await assert.rejects(() => mkt.cancelOrder({ order: placed.order }, ctx, approver), /worth less than the fee/);
    assert.equal(shown.slice(beforeDust), '', 'no terminal prompt on dust refusal');

    // If remainder UTXO is already spent on-chain, refuse before prompting.
    env.utxos.delete(`${fillTxid}:1`);
    await assert.rejects(() => mkt.cancelOrder({ order: placed.order }, ctx, approver), /nothing is left of this order to take back/);
    assert.equal(shown.slice(beforeDust), '');

    // Restore the 6-unit remainder UTXO and reclaim it.
    env.utxos.set(`${fillTxid}:1`, { confirmations: 2, value: '6.00000000', asset: BASE, scriptPubKey: { hex: rec.spk } });
    const mark = shown.length;
    const cancelP = mkt.cancelOrder({ order: placed.order }, ctx, approver);
    const prompt = await answerNext(mark);
    assert.match(prompt, /Take back 6 XBIG/);
    const res = await cancelP;
    assert.equal(res.order, placed.order);
    const parsed = parseRefundRaw(env.broadcasted[0].rawHex);
    assert.equal(parsed.prevTxid, fillTxid);
    assert.equal(parsed.prevVout, 1);
    assert.equal(parsed.outs[0].value + parsed.outs[1].value, 600000000n);
  } finally {
    approver.close();
    await new Promise((r) => env.relaySrv.close(r));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('cancelOrder falls back to scantxoutset when the relay omits partial fills', async () => {
  const env = makeStandInEnv();
  await new Promise((r) => env.relaySrv.listen(0, '127.0.0.1', r));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sequentia-connect-scan-'));
  const input = new PassThrough(), output = new PassThrough();
  let shown = '';
  output.on('data', (d) => { shown += d; });
  const approver = terminalApprover({ input, output, timeoutMs: 2000 });
  const answerNext = async (from) => {
    for (let i = 0; i < 200 && !shown.slice(from).includes('Approve? Type yes or no: '); i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
    input.write('yes\n');
    return shown.slice(from);
  };
  try {
    const relay = `http://127.0.0.1:${env.relaySrv.address().port}`;
    const meta = assetMeta({ core: env.core });
    await meta.ready;
    const mkt = market({ core: env.core, relay, seqobCli: '/bin/false', datadir: dir, meta });
    const ctx = { origin: ORIGIN };

    const placeP = mkt.placeOrder({
      type: 'limit', base: BASE, quote: QUOTE, side: 'sell',
      amount: '1000000000', price: '200000000', post_only: true, take_back_after: 3600,
    }, ctx, approver);
    await answerNext(0);
    const placed = await placeP;
    const rec = JSON.parse(fs.readFileSync(path.join(dir, 'orders.json'), 'utf8')).orders[0];

    // Spend the original outpoint and place a remainder on-chain while the relay reports zero fills.
    const fillTxid = 'ee'.repeat(32);
    env.utxos.delete(`${rec.txid}:${rec.vout}`);
    env.utxos.set(`${fillTxid}:2`, {
      confirmations: 3, value: '3.50000000', asset: BASE, scriptPubKey: { hex: rec.spk },
    });
    env.setFills([]);
    env.setMedianTime(rec.expiry + 10);

    const mark = shown.length;
    const cancelP = mkt.cancelOrder({ order: placed.order }, ctx, approver);
    const prompt = await answerNext(mark);
    assert.match(prompt, /Take back 3\.5 XBIG/);
    const res = await cancelP;
    assert.equal(res.order, placed.order);
    const parsed = parseRefundRaw(env.broadcasted[0].rawHex);
    assert.equal(parsed.prevTxid, fillTxid);
    assert.equal(parsed.prevVout, 2);
    assert.equal(parsed.outs[0].value + parsed.outs[1].value, 350000000n);
  } finally {
    approver.close();
    await new Promise((r) => env.relaySrv.close(r));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('resolveDisplayOrientation validates hints strictly and falls back to stablecoin-quote orientation', () => {
  const YUSD = '11'.repeat(31) + '01';
  const XTEST = '22'.repeat(31) + '02';
  const USDX = '33'.repeat(31) + '03';
  const XBTC = '44'.repeat(31) + '04';
  const EVIL = '55'.repeat(31) + '05';
  const names = { [YUSD]: 'YUSD', [XTEST]: 'XTEST', [USDX]: 'USDX', [XBTC]: 'XBTC', [EVIL]: 'EVIL' };
  const fakeMeta = { ticker: (h) => names[h] || h };

  // Canonical without hint stays canonical for non-stablecoin pairs.
  assert.deepEqual(
    resolveDisplayOrientation({ base: YUSD, quote: XTEST, params: {}, meta: fakeMeta }),
    { base: YUSD, quote: XTEST, inverted: false, source: 'canonical' },
  );

  // Valid inverted hints in all supported shapes.
  for (const params of [
    { display_base: XTEST, display_quote: YUSD },
    { displayBase: XTEST, displayQuote: YUSD },
    { display_pair: { base: XTEST, quote: YUSD } },
    { displayPair: { base: XTEST, quote: YUSD } },
    { inverted: true },
    { display_base: XTEST.toUpperCase(), display_quote: YUSD.toUpperCase(), inverted: true },
  ]) {
    assert.deepEqual(
      resolveDisplayOrientation({ base: YUSD, quote: XTEST, params, meta: fakeMeta }),
      { base: XTEST, quote: YUSD, inverted: true, source: 'hint' },
    );
  }

  // Natural stablecoin-quote fallback when base is a fiat stablecoin (e.g. USDX / BTC or USDX / XBTC).
  assert.deepEqual(
    resolveDisplayOrientation({ base: USDX, quote: 'BTC', params: {}, meta: fakeMeta }),
    { base: 'BTC', quote: USDX, inverted: true, source: 'natural' },
  );
  assert.deepEqual(
    resolveDisplayOrientation({ base: USDX, quote: XBTC, params: {}, meta: fakeMeta }),
    { base: XBTC, quote: USDX, inverted: true, source: 'natural' },
  );
  // Explicit canonical hint overrides natural fallback.
  assert.deepEqual(
    resolveDisplayOrientation({ base: USDX, quote: XBTC, params: { inverted: false }, meta: fakeMeta }),
    { base: USDX, quote: XBTC, inverted: false, source: 'hint' },
  );
  assert.deepEqual(
    resolveDisplayOrientation({ base: USDX, quote: XBTC, params: { display_base: USDX, display_quote: XBTC }, meta: fakeMeta }),
    { base: USDX, quote: XBTC, inverted: false, source: 'hint' },
  );

  // Spoofed, partial, malformed, or contradictory hints are ignored safely (never invert).
  for (const bad of [
    { displayBase: EVIL, displayQuote: YUSD },
    { displayBase: XTEST, displayQuote: EVIL },
    { displayBase: XTEST, displayQuote: XTEST },
    { displayBase: XTEST },
    { displayQuote: YUSD },
    { display_base: '1000 BTC', display_quote: 'USDX' },
    { displayBase: '\x1b[31mBTC', displayQuote: YUSD },
    { displayPair: 'XTEST/YUSD' },
    { display_pair: { base: EVIL, quote: YUSD } },
    { inverted: 'true' },
    { inverted: 1 },
    { inverted: null },
    { display_pair: null, inverted: true },
    { displayBase: YUSD, displayQuote: XTEST, inverted: true },
    { displayBase: XTEST, displayQuote: YUSD, inverted: false },
  ]) {
    assert.deepEqual(
      resolveDisplayOrientation({ base: YUSD, quote: XTEST, params: bad, meta: fakeMeta }),
      { base: YUSD, quote: XTEST, inverted: false, source: 'ignored' },
    );
  }
  // Explicitly null hint also suppresses natural stablecoin-quote inversion.
  assert.deepEqual(
    resolveDisplayOrientation({ base: USDX, quote: XBTC, params: { inverted: null }, meta: fakeMeta }),
    { base: USDX, quote: XBTC, inverted: false, source: 'ignored' },
  );
});

test('formatInvertedPrice preserves exact reciprocals and rounds non-terminating prices conservatively', () => {
  // Exact reciprocals (same and mixed precisions).
  assert.equal(formatInvertedPrice(50_000_000n, { basePrec: 8, quotePrec: 8, viewSide: 'sell' }), '2');
  assert.equal(formatInvertedPrice(200_000_000n, { basePrec: 8, quotePrec: 8, viewSide: 'buy' }), '0.5');
  assert.equal(formatInvertedPrice(2000n, { basePrec: 2, quotePrec: 8, viewSide: 'sell' }), '50000');
  // Terminating reciprocal requiring more than basePrec decimal places stays exact (100/64 = 1.5625).
  assert.equal(formatInvertedPrice(64n, { basePrec: 2, quotePrec: 2, viewSide: 'sell' }), '1.5625');
  assert.equal(formatInvertedPrice(64n, { basePrec: 2, quotePrec: 2, viewSide: 'buy' }), '1.5625');

  // Non-terminating reciprocal (BTC / USDX at 2103 sats/USDX -> 47551.1174512601... USDX/BTC):
  // view buy rounds UP (never understates max price); view sell rounds DOWN (never overstates proceeds).
  assert.equal(formatInvertedPrice(2103n, { basePrec: 8, quotePrec: 8, viewSide: 'buy' }), '~47551.11745127');
  assert.equal(formatInvertedPrice(2103n, { basePrec: 8, quotePrec: 8, viewSide: 'sell' }), '~47551.11745126');

  // Sub-atom reciprocal extends decimals instead of printing 0.
  assert.equal(formatInvertedPrice(20_000_000_000_000_000n, { basePrec: 8, quotePrec: 8, viewSide: 'sell' }), '0.000000005');
  assert.equal(formatInvertedPrice(30_000_000_000_000_000n, { basePrec: 8, quotePrec: 8, viewSide: 'sell' }), '~0.000000003333');
  assert.equal(formatInvertedPrice(30_000_000_000_000_000n, { basePrec: 8, quotePrec: 8, viewSide: 'buy' }), '~0.000000003334');

  // Astronomically large canonical price stays bounded and never prints 0.
  assert.equal(formatInvertedPrice(10n ** 30n, { basePrec: 8, quotePrec: 8, viewSide: 'sell' }), '<0.000000000000000001');
});

test('inverted order headlines match You give / You get, ignore spoofed hints, and stay consistent in getOrders', async () => {
  const YUSD = '11'.repeat(31) + '01';
  const XTEST = '22'.repeat(31) + '02';
  const USDX = '33'.repeat(31) + '03';
  const XBTC = '44'.repeat(31) + '04';
  const EVIL = '55'.repeat(31) + '05';
  const env = makeStandInEnv({
    assetLabels: { YUSD, XTEST, USDX, XBTC },
    registryIdx: {
      [YUSD]: [YUSD, 'YUSD', 'Test YUSD', 8],
      [XTEST]: [XTEST, 'XTEST', 'Test XTEST', 8],
      [USDX]: [USDX, 'USDX', 'USDX', 2],
      [XBTC]: [XBTC, 'XBTC', 'Wrapped BTC', 8],
    },
  });
  await new Promise((r) => env.relaySrv.listen(0, '127.0.0.1', r));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sequentia-connect-inv-'));
  const input = new PassThrough(), output = new PassThrough();
  let shown = '';
  output.on('data', (d) => { shown += d; });
  const approver = terminalApprover({ input, output, timeoutMs: 2000 });
  const answerNext = async (from, yes) => {
    for (let i = 0; i < 200 && !shown.slice(from).includes('Approve? Type yes or no: '); i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
    const chunk = shown.slice(from);
    input.write((yes ? 'yes' : 'no') + '\n');
    return chunk;
  };
  try {
    const baseUrl = `http://127.0.0.1:${env.relaySrv.address().port}`;
    const meta = assetMeta({ registry: `${baseUrl}/registry.json`, core: env.core });
    await meta.ready;
    const mkt = market({ core: env.core, relay: baseUrl, seqobCli: '/bin/false', datadir: dir, meta });
    const ctx = { origin: ORIGIN };

    // 1. Canonical limit order (no hint, non-stablecoin pair): unchanged canonical headline.
    let mark = shown.length;
    const canonP = mkt.placeOrder({
      type: 'limit', base: YUSD, quote: XTEST, side: 'buy',
      amount: '2000000000', price: '50000000', post_only: true,
    }, ctx, approver);
    const canonPrompt = await answerNext(mark, false);
    assert.match(canonPrompt, /Buy 20 YUSD at 0\.5 XTEST each, or better/);
    assert.match(canonPrompt, /Market: YUSD \/ XTEST/);
    assert.match(canonPrompt, /Rests on the book: sells 10 XTEST for 20 YUSD/);
    await assert.rejects(() => canonP, /the user rejected the request/);

    // 2. Inverted limit sell of 10 XTEST at 2 YUSD (canonical: Buy 20 YUSD at 0.5 XTEST):
    //    headline MUST say "Sell 10 XTEST at 2 YUSD each, or better" matching "sells 10 XTEST for 20 YUSD".
    mark = shown.length;
    const invSellP = mkt.placeOrder({
      type: 'limit', base: YUSD, quote: XTEST, side: 'buy',
      amount: '2000000000', price: '50000000', post_only: true,
      display_base: XTEST, display_quote: YUSD,
    }, ctx, approver);
    const invSellPrompt = await answerNext(mark, true);
    assert.match(invSellPrompt, /Sell 10 XTEST at 2 YUSD each, or better/);
    assert.match(invSellPrompt, /Market: XTEST \/ YUSD/);
    assert.match(invSellPrompt, /Rests on the book: sells 10 XTEST for 20 YUSD/);
    const invSellPlaced = await invSellP;
    assert.ok(invSellPlaced.order);

    // 3. Inverted limit buy of 10 XTEST at 2 YUSD (canonical: Sell 20 YUSD at 0.5 XTEST).
    mark = shown.length;
    const invBuyP = mkt.placeOrder({
      type: 'limit', base: YUSD, quote: XTEST, side: 'sell',
      amount: '2000000000', price: '50000000', post_only: true,
      displayBase: XTEST, displayQuote: YUSD,
    }, ctx, approver);
    const invBuyPrompt = await answerNext(mark, true);
    assert.match(invBuyPrompt, /Buy 10 XTEST at 2 YUSD each, or better/);
    assert.match(invBuyPrompt, /Market: XTEST \/ YUSD/);
    assert.match(invBuyPrompt, /Rests on the book: sells 20 YUSD for 10 XTEST/);
    const invBuyPlaced = await invBuyP;
    assert.ok(invBuyPlaced.order);

    // 4. Open orders consistency in getOrders() before and after partial fills.
    env.setConfirmations(1);
    await mkt.progress();
    const stored = JSON.parse(fs.readFileSync(path.join(dir, 'orders.json'), 'utf8')).orders;
    const sellRec = stored.find((o) => o.id === invSellPlaced.order);
    const buyRec = stored.find((o) => o.id === invBuyPlaced.order);

    let view = await mkt.getOrders(ctx);
    const sellOrd = view.orders.find((o) => o.order === invSellPlaced.order);
    assert.equal(sellOrd.side, 'buy');
    assert.deepEqual(sellOrd.market, { base: YUSD, quote: XTEST });
    assert.equal(sellOrd.amount, '2000000000');
    assert.deepEqual(sellOrd.display, {
      inverted: true,
      market: { base: XTEST, quote: YUSD },
      side: 'sell',
      amount: '1000000000',
      filled: '0',
      price: '200000000',
      price_text: '2',
    });

    const buyOrd = view.orders.find((o) => o.order === invBuyPlaced.order);
    assert.equal(buyOrd.side, 'sell');
    assert.deepEqual(buyOrd.display, {
      inverted: true,
      market: { base: XTEST, quote: YUSD },
      side: 'buy',
      amount: '1000000000',
      filled: '0',
      price: '200000000',
      price_text: '2',
    });

    // Simulate 40% partial fills on both resting orders and verify display.filled agrees.
    env.setFills([
      {
        offer_id: sellRec.offer_id, maker_pubkey: sellRec.maker_pubkey,
        txid: 'a1'.repeat(32), spent: `${sellRec.txid}:${sellRec.vout}`,
        filled: '400000000', remainder: '600000000',
        credit: { value: '800000000' }, rest: { vout: 1 }, state: 'final', height: 501,
      },
      {
        offer_id: buyRec.offer_id, maker_pubkey: buyRec.maker_pubkey,
        txid: 'b2'.repeat(32), spent: `${buyRec.txid}:${buyRec.vout}`,
        filled: '800000000', remainder: '1200000000',
        credit: { value: '400000000' }, rest: { vout: 1 }, state: 'final', height: 502,
      },
    ]);
    view = await mkt.getOrders(ctx);
    const sellAfter = view.orders.find((o) => o.order === invSellPlaced.order);
    assert.equal(sellAfter.filled, '800000000');
    assert.equal(sellAfter.display.filled, '400000000');
    assert.equal(sellAfter.holds, '600000000');
    const buyAfter = view.orders.find((o) => o.order === invBuyPlaced.order);
    assert.equal(buyAfter.filled, '800000000');
    assert.equal(buyAfter.display.filled, '400000000');

    // Inverted buy order whose partial fills round credit up to want_atoms while sell atoms
    // still remain locked must stay strictly below 100% filled until holds reaches 0.
    env.setFills([{
      offer_id: buyRec.offer_id, maker_pubkey: buyRec.maker_pubkey,
      txid: 'b3'.repeat(32), spent: `${buyRec.txid}:${buyRec.vout}`,
      filled: '1999999999', remainder: '1',
      credit: { value: '1000000000' }, rest: { vout: 1 }, state: 'final', height: 503,
    }]);
    view = await mkt.getOrders(ctx);
    const buyNearDone = view.orders.find((o) => o.order === invBuyPlaced.order);
    assert.equal(buyNearDone.holds, '1');
    assert.equal(buyNearDone.display.filled, '999999999');
    assert.ok(BigInt(buyNearDone.display.filled) < BigInt(buyNearDone.display.amount));

    // 5. Inverted taking order (partial immediate fill at better price + rest):
    //    Offer sells 10 YUSD for 4 XTEST (rate 4/10 = 0.4 XTEST/YUSD = 2.5 YUSD/XTEST).
    //    Order buys 20 YUSD at 0.5 XTEST (sells XTEST at 2 YUSD): takes 4 XTEST for 10 YUSD now,
    //    rests 5 XTEST for 10 YUSD -> total headline MUST be "Sell 9 XTEST at 2 YUSD each, or better".
    env.setOffers([{
      offer_id: 'ask-better',
      maker_pubkey: '02' + 'ab'.repeat(32),
      pair: { base_asset: YUSD, quote_asset: XTEST },
      offer_asset: YUSD,
      want_asset: XTEST,
      offer_amount: '1000000000',
      expires_at_unix: 0,
      covenant: { rate_num: '4', rate_den: '10', min_lot: '1' },
    }]);
    mark = shown.length;
    const mixedP = mkt.placeOrder({
      type: 'limit', base: YUSD, quote: XTEST, side: 'buy',
      amount: '2000000000', price: '50000000',
      display_base: XTEST, display_quote: YUSD,
    }, ctx, approver);
    const mixedPrompt = await answerNext(mark, false);
    assert.match(mixedPrompt, /Sell 9 XTEST at 2 YUSD each, or better/);
    assert.match(mixedPrompt, /You give: 4 XTEST/);
    assert.match(mixedPrompt, /You get:\s+10 YUSD/);
    assert.match(mixedPrompt, /Rests on the book: sells 5 XTEST for 10 YUSD/);
    await assert.rejects(() => mixedP, /the user rejected the request/);

    // 6. Inverted market order matches You give / You get exactly.
    mark = shown.length;
    const mktP = mkt.placeOrder({
      type: 'market', base: YUSD, quote: XTEST, side: 'buy',
      amount: '1000000000',
      inverted: true,
    }, ctx, approver);
    const mktPrompt = await answerNext(mark, false);
    assert.match(mktPrompt, /Sell 4 XTEST at the market/);
    assert.match(mktPrompt, /Market: XTEST \/ YUSD/);
    assert.match(mktPrompt, /You give: 4 XTEST/);
    assert.match(mktPrompt, /You get:\s+10 YUSD/);
    await assert.rejects(() => mktP, /the user rejected the request/);

    // 6b. Canonical partial IOC limit order (rest: false) reports actual traded amount in headline + partial note.
    mark = shown.length;
    const iocP = mkt.placeOrder({
      type: 'limit', base: YUSD, quote: XTEST, side: 'buy',
      amount: '2000000000', price: '50000000', rest: false,
    }, ctx, approver);
    const iocPrompt = await answerNext(mark, false);
    assert.match(iocPrompt, /Buy 10 YUSD at 0\.5 XTEST each, or better/);
    assert.match(iocPrompt, /You give: 4 XTEST/);
    assert.match(iocPrompt, /You get:\s+10 YUSD/);
    assert.match(iocPrompt, /The book holds only 10 YUSD at your price or better; the rest is not traded/);
    await assert.rejects(() => iocP, /the user rejected the request/);
    env.setOffers([]);

    // 7. Natural stablecoin-quote fallback with mixed precision (USDX 2 dec / XBTC 8 dec):
    //    No hint supplied -> displays XBTC / USDX with exact inverted price 50000 USDX!
    mark = shown.length;
    const natP = mkt.placeOrder({
      type: 'limit', base: USDX, quote: XBTC, side: 'buy',
      amount: '5000000', price: '2000', post_only: true,
    }, ctx, approver);
    const natPrompt = await answerNext(mark, false);
    assert.match(natPrompt, /Sell 1 XBTC at 50000 USDX each, or better/);
    assert.match(natPrompt, /Market: XBTC \/ USDX/);
    assert.match(natPrompt, /Rests on the book: sells 1 XBTC for 50000 USDX/);
    await assert.rejects(() => natP, /the user rejected the request/);

    // 8. Spoofed hints (fake asset, fake side, fake amount/price, contradictory flag) are ignored safely:
    //    headline ALWAYS agrees mathematically with You give / You get & Rests on the book!
    mark = shown.length;
    const spoofP = mkt.placeOrder({
      type: 'limit', base: YUSD, quote: XTEST, side: 'buy',
      amount: '2000000000', price: '50000000', post_only: true,
      displayBase: EVIL, displayQuote: 'FAKE_FREE_BTC',
      displaySide: 'sell', displayAmount: '1', displayPrice: '999999',
    }, ctx, approver);
    const spoofPrompt = await answerNext(mark, false);
    assert.match(spoofPrompt, /Buy 20 YUSD at 0\.5 XTEST each, or better/);
    assert.match(spoofPrompt, /Market: YUSD \/ XTEST/);
    assert.match(spoofPrompt, /Rests on the book: sells 10 XTEST for 20 YUSD/);
    assert.doesNotMatch(spoofPrompt, /FAKE_FREE_BTC|999999|EVIL/);
    await assert.rejects(() => spoofP, /the user rejected the request/);

    // Valid inverted pair + spoofed displaySide trying to say 'buy' when actually selling XTEST:
    // displaySide is completely ignored so headline still says "Sell 10 XTEST" matching "sells 10 XTEST"!
    mark = shown.length;
    const spoofSideP = mkt.placeOrder({
      type: 'limit', base: YUSD, quote: XTEST, side: 'buy',
      amount: '2000000000', price: '50000000', post_only: true,
      displayBase: XTEST, displayQuote: YUSD, displaySide: 'buy',
    }, ctx, approver);
    const spoofSidePrompt = await answerNext(mark, false);
    assert.match(spoofSidePrompt, /Sell 10 XTEST at 2 YUSD each, or better/);
    assert.match(spoofSidePrompt, /Rests on the book: sells 10 XTEST for 20 YUSD/);
    await assert.rejects(() => spoofSideP, /the user rejected the request/);

    // Non-decimal / boolean amount or price, or non-string array asset IDs are rejected fail-closed.
    await assert.rejects(() => mkt.placeOrder({
      type: 'limit', base: [YUSD], quote: [YUSD], side: 'buy', amount: '2000000000', price: '50000000',
    }, ctx, approver), /base and quote must be two different 64-hex asset ids/);
    await assert.rejects(() => mkt.placeOrder({
      type: 'limit', base: YUSD, quote: XTEST, side: 'buy', amount: true, price: '50000000',
    }, ctx, approver), /amount must be more than zero/);
    await assert.rejects(() => mkt.placeOrder({
      type: 'limit', base: YUSD, quote: XTEST, side: 'buy', amount: '2000000000', price: '0x10',
    }, ctx, approver), /limit order needs its price/);
  } finally {
    approver.close();
    await new Promise((r) => env.relaySrv.close(r));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('buildRefundTx reclaims both guarded and pre-upgrade legacy covenants using matching control blocks', () => {
  const refundPriv = new Uint8Array(32).fill(7);
  const makerX = bytesToHex(schnorr.getPublicKey(refundPriv));
  const order = {
    assetA: BASE, assetB: QUOTE,
    rateNum: 100n, rateDen: 1000n, minLot: 10n,
    expiryLocktime: 1_700_003_600,
    makerProg: MAKER_PROG, makerVer: 1, makerX,
  };
  const guarded = deriveTaptree(order);
  const legacy = deriveLegacyTaptree(order);
  assert.notEqual(bytesToHex(guarded.scriptPubKey), bytesToHex(legacy.scriptPubKey));
  assert.notEqual(bytesToHex(guarded.refundControlBlock), bytesToHex(legacy.refundControlBlock));

  const txGuarded = buildRefundTx({
    order, txid: '11'.repeat(32), vout: 0, lockedAtoms: 10000n, feeAtoms: 500n,
    destSpkHex: '5120' + MAKER_PROG, genesisHex: GENESIS, refundPriv,
    spkHex: bytesToHex(guarded.scriptPubKey),
  });
  const txLegacy = buildRefundTx({
    order, txid: '11'.repeat(32), vout: 0, lockedAtoms: 10000n, feeAtoms: 500n,
    destSpkHex: '5120' + MAKER_PROG, genesisHex: GENESIS, refundPriv,
    spkHex: bytesToHex(legacy.scriptPubKey),
  });
  assert.ok(txGuarded.rawHex.includes(bytesToHex(guarded.refundControlBlock)));
  assert.ok(txLegacy.rawHex.includes(bytesToHex(legacy.refundControlBlock)));
  assert.notEqual(txGuarded.sighash, txLegacy.sighash);
});
