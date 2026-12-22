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
import { market, buildRefundTx } from '../src/market.mjs';
import { assetMeta } from '../src/stack.mjs';
import { terminalApprover } from '../src/approve.mjs';
import { atomsToDecimalString, amountToAtoms } from '../src/rpc.mjs';
import { schnorr } from '../vendor/btc.js';
import { hexToBytes, bytesToHex, leafHash, NUMS } from '../vendor/covenant.js';
import { verifyOffer } from '../vendor/seqob.js';

const ORIGIN = 'https://sequentiatestnet.com';
const BASE = 'aa'.repeat(31) + '01';
const QUOTE = 'bb'.repeat(31) + '02';
const GENESIS = 'dd'.repeat(31) + '05';
const MAKER_PROG = '11'.repeat(32);

function makeStandInEnv({ initialMedian = 1_700_000_000, held = 100_000_000_000_000_000n } = {}) {
  let medianTime = initialMedian;
  let confirmations = 0;
  const sentToAddress = [];
  const broadcasted = [];
  const rawTxs = new Map();
  const utxos = new Map();
  const postedOffers = [];
  const cancelledOffers = [];
  let fills = [];

  const relaySrv = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : null;
    const send = (code, obj) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); };
    if (req.method === 'GET' && /\/orderbook$/.test(req.url)) return send(200, { offers: [], statuses: [] });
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
      if (method === 'dumpassetlabels') return { XBIG: BASE, YUSD: QUOTE };
      if (method === 'getfeeexchangerates') return { [BASE]: 100000000, [QUOTE]: 100000000 };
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
