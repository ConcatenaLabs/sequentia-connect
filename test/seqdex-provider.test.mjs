import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { terminalApprover } from '../src/approve.mjs';
import { startServer } from '../src/server.mjs';
import { makeStack } from '../src/stack.mjs';

const origin = 'https://dex.example';
const asset = 'ab'.repeat(32), vault = '12'.repeat(32), txid = '34'.repeat(32), commitment = '56'.repeat(32);
const fee = { asset, atoms: '200' };
const spot = { base: asset, quote: 'BTC', offerId: 'offer-1', side: 'buy', takeBase: '10000' };
const paylock = { priceSat: '1000', feeMode: 'PREPAID_CREDIT' };
const covenant = { ...paylock, priceSatNum: '1', priceSatDen: '10', minLot: '6000', bond: { asset, atoms: '10' } };
const swap = { floor: 1000, deadline: 1012, fee, btcFeeSats: '120', confidential: false };
const state = { vault_id: vault, funding_epoch: '3', state_seq: '7', fee, margin_usd: '20000000000' };
const order = { market_id: 1, side: 'buy', type: 'market', size: '100000000', priced_in: 'BTC',
  price: '31000000000', price_decimals: 12, rest: false, reduce_only: false, leverage: 10 };
const base = { marketId: 1, delta: order.size, before: '0', price: '300000000000', aggressor: true };
const hedge = { marketId: 0, delta: '-3000000', before: '0', price: '10000000000000', aggressor: true };
const trade = { ...state, fills: [base, hedge], fee_bps: 2, settle_decimals: 6, fee: { asset, atoms: '600000' } };
const pledge = { ...state, fund_height: 1000, longstop: 5320, btc_price: hedge.price, btcFeeSats: '140' };
const account = {
  settle: { ticker: 'USDC', decimals: 6, balance: '125000000' }, realized_pnl_usd: '-123',
  collateral: [{ market_id: 3, balance: '200', init_bps: 8000, maint_bps: 9000 }],
  btc_pledge: { sats: '50000', credit_active: true },
  positions: [{ market_id: 0, size: '-3000000', entry_price: hedge.price, entry_funding: '-10' }],
};
const credits = { asset: 'BTC', creditAsset: asset, availableAtoms: '200', lockedAtoms: '50' };
const change = { asset, amount: '12345' };
const submitted = { txid }, pending = { state: 'pending', swapId: txid };
const requests = {
  dexFillPayLock: [{ ...spot, paylock }, swap, pending],
  dexSwapConfidentialBtc: [{ ...spot, paylock, side: 'sell' }, { ...swap, confidential: true }, pending],
  openPerpAccount: [change, { ...state, funding_epoch: '0', state_seq: '0' }, submitted],
  splicePerpAccount: [{ ...change, direction: 'withdraw' }, state, submitted],
  placePerpOrder: [order, trade, { filled: order.size, state_seq: '8' }],
  pledgePerpBtc: [{ sats: '50000' }, pledge, submitted],
  exitPerpAccount: [{}, { ...state, notional_usd: '600000000000' }, submitted],
};
const reads = { getPerpAccount: [{}, account], getFeeCreditStatus: [{ asset: 'BTC' }, credits] };
const all = { ...requests, ...reads };
const disconnected = { code: 'no_session', message: 'this site is not connected; call connect first' };
const locked = { message: 'the wallet is locked' };
const invalid = { code: 'INVALID_PARAMS' }, mismatch = { code: 'SEQDEX_MISMATCH' };
const failed = { code: 'SEQDEX_FAILED' }, unavailable = { code: 'SEQDEX_UNAVAILABLE' };
const features = ['paylock', 'confidential-btc', 'fee-credit', 'perp-vault', 'perp-btc-pairs'];
const privateData = { pset: 'cHNldP8BAgME', seed: 'secret words', privateKey: 'de'.repeat(32) };
const hidden = /secret words|cHNldP8BAgME|(?:de){32}|(?:56){32}|pset|privateKey|seed|sighash/i;

function harness(t, configure = () => {}) {
  const datadir = fs.mkdtempSync(path.join(os.tmpdir(), 'sequentia-connect-seqdex-'));
  t.after(() => fs.rmSync(datadir, { recursive: true, force: true }));
  const ctx = { origin, connected: true };
  const h = { ctx, datadir, generation: 1, unlocked: true, checks: 0, prompts: [], confirms: [], prepares: [] };
  const backend = {
    unlocked: () => { h.checks++; return h.unlocked; },
    walletGen: () => h.generation,
  };
  for (const [method, [, review, result]] of Object.entries(requests)) {
    backend[method] = {
      prepare(intent) {
        h.prepares.push(intent);
        h.plan = { params: intent.params, review: structuredClone(review), commitment, ...privateData };
        return h.plan;
      },
      confirm(payload) {
        h.confirms.push(payload);
        return { ...result, ...privateData };
      },
    };
  }
  for (const [method, [, result]] of Object.entries(reads)) {
    backend[method] = (intent) => {
      h.prepares.push(intent);
      return { ...result, ...privateData };
    };
  }
  const approver = { ask(display) {
    h.prompts.push(display);
    return h.decide ? h.decide(display) : true;
  } };
  h.backend = backend;
  configure(h);
  h.stack = makeStack({ cfg: {}, lightning: [], seqdex: h.backend, approver, datadir, version: 'test' });
  h.run = (method, params = all[method][0], context = ctx) => h.stack.handle(method, params, context);
  h.caps = () => h.stack.handle('getCapabilities', {}, { origin, connected: false });
  return h;
}

test('absent and incomplete hooks stay hidden and refuse direct requests before wallet access', async (t) => {
  for (const setup of [
    (h) => { h.backend = undefined; },
    (h) => {
      for (const name in requests) delete h.backend[name].confirm;
      for (const name in reads) h.backend[name] = {};
    },
  ]) {
    const h = harness(t, setup);
    const caps = await h.caps();
    for (const f of features) assert.ok(!caps.features.includes(f));
    for (const name in all) {
      assert.ok(!caps.methods.includes(name));
      await assert.rejects(h.run(name), unavailable);
      await assert.rejects(h.run(name, {}, { origin, connected: false }), disconnected);
    }
    assert.equal(h.checks, 0);
    assert.deepEqual(h.prepares, []);
    assert.deepEqual(h.prompts, []);
  }
  const partial = harness(t, (h) => { delete h.backend.exitPerpAccount.prepare; });
  const caps = await partial.caps();
  assert.ok(!caps.methods.includes('exitPerpAccount'));
  assert.ok(caps.methods.includes('placePerpOrder'));
  assert.ok(caps.features.includes('perp-btc-pairs'));
  assert.ok(!caps.features.includes('perp-vault'));
  await assert.rejects(partial.run('exitPerpAccount'), unavailable);
  assert.equal(partial.checks, 0);
});

test('each configured method requires a connected site and an unlocked wallet', async (t) => {
  const h = harness(t);
  const caps = await h.caps();
  assert.deepEqual(caps.features, features);
  for (const name in all) {
    assert.equal(caps.methods.filter((m) => m === name).length, 1);
    await assert.rejects(h.run(name, null, { origin, connected: false }), disconnected);
  }
  assert.equal(h.checks, 0);
  h.unlocked = false;
  for (const name in all) await assert.rejects(h.run(name), locked);
  assert.deepEqual(h.prepares, []);
  assert.deepEqual(h.prompts, []);
});

test('one approval binds the exact site, request, review and commitment for every change', async (t) => {
  for (const [method, [params, review, result]] of Object.entries(requests)) {
    const h = harness(t);
    assert.deepEqual(await h.run(method), result);
    assert.equal(h.prompts.length, 1);
    const { digest, ...display } = h.prompts[0];
    assert.equal(display.origin, origin);
    assert.match(display.lines.join('\n'), /Action: .+\n/);
    assert.match(display.lines.at(-1), /^Warning: /);
    assert.doesNotMatch(JSON.stringify(display), hidden);
    const payload = { ...h.prepares[0], review, commitment };
    assert.deepEqual(h.prepares, [{ origin, method, params }]);
    assert.equal(digest, createHash('sha256').update(JSON.stringify([payload, display])).digest('hex'));
    assert.deepEqual(h.confirms, [{ ...payload, digest }]);
    h.decide = () => false;
    await assert.rejects(h.run(method), { code: 'rejected', message: 'the user rejected the request' });
    assert.equal(h.confirms.length, 1);
  }
});

test('the terminal shows both legs of a BTC pair, one fee and one atomic approval', async (t) => {
  const h = harness(t);
  const input = new PassThrough(), output = new PassThrough();
  const terminal = terminalApprover({ input, output, timeoutMs: 2000 });
  t.after(() => terminal.close());
  h.decide = terminal.ask;
  let shown = '';
  output.on('data', (data) => { shown += data; });
  const pending = h.run('placePerpOrder');
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(h.confirms.length, 0);
  assert.ok(shown.includes('from ' + origin));
  assert.match(shown, /Market: ETH-BTC/);
  assert.match(shown, /ETH-USD: Buy 1 ETH at 3000 USD/);
  assert.match(shown, /BTC-USD: Sell 0.03 BTC at 100000 USD/);
  assert.match(shown, /USD notional: 3000 USD/);
  assert.match(shown, /BTC notional: 0.03 BTC \(3000000 sats\)/);
  assert.match(shown, /Trading fee: 600000 atoms/);
  assert.match(shown, /Leverage: 10x/);
  assert.match(shown, /Available margin after: 200 USD/);
  assert.match(shown, /Next state: 8/);
  assert.match(shown, /One signature.*both legs.*atomic/);
  assert.doesNotMatch(shown, hidden);
  assert.equal(shown.split('Approve?').length, 2);
  input.write('yes\n');
  assert.deepEqual(await pending, requests.placePerpOrder[2]);
  assert.equal(h.confirms.length, 1);
});

function summary(display) {
  return Object.fromEntries(display.lines.map((line) => line.split(': ')));
}

test('PayLock shows both chains, disclosure, reservation risk, and credit or drip fees', async (t) => {
  const h = harness(t);
  await h.run('dexFillPayLock', { ...spot, paylock_covenant: covenant });
  const d = h.prompts[0], rows = summary(d);
  assert.match(rows.Action, /covenant/);
  assert.match(rows['You send'], /0.00001 BTC \(1000 sats\)/);
  assert.match(rows['You receive'], /10000 atoms/);
  assert.match(rows['Reservation bond'], /10 atoms/);
  assert.match(rows['Settlement fee'], /1000 BtcFeeCredit/);
  assert.match(rows['Bitcoin heights'], /1010.*1300/);
  assert.match(d.lines.at(-1), /lose it/);
  await h.run('dexSwapConfidentialBtc');
  assert.match(h.prompts[1].lines.at(-1), /public.*Sequentia leg is confidential.*reveals the BTC price/);
  assert.match(summary(h.prompts[1])['You receive'], /1000 sats/);
  h.backend.dexFillPayLock.prepare = ({ params }) => ({ params, review: { ...swap, dripAtoms: '2' }, commitment });
  await h.run('dexFillPayLock', { ...spot, paylock: { ...paylock, feeMode: 'SEQ_DRIP' } });
  assert.match(summary(h.prompts[2])['Settlement fee'], /2 atoms.*stakers/);
});

test('one USD leg, reduce-only sell, a non-eight-decimal market and half-away satoshi rounding', async (t) => {
  const h = harness(t);
  const prepare = (fills, atoms) => ({ params }) => ({ params, review: { ...trade, fills, fee: { asset, atoms } }, commitment });
  h.backend.placePerpOrder.prepare = prepare([{ ...base, delta: '-100000000', before: '100000000', aggressor: false }], '0');
  await h.run('placePerpOrder', { ...order, type: 'limit', rest: true, reduce_only: true, side: 'sell',
    priced_in: 'USD', price_decimals: 8, price: base.price });
  const d = h.prompts[0], rows = summary(d);
  assert.equal(rows.Market, 'ETH-USD');
  assert.equal(rows['ETH position'], 'From long 1 to flat');
  assert.equal(rows['BTC-USD'], undefined);
  assert.doesNotMatch(d.lines.at(-1), /both legs/);
  h.backend.placePerpOrder.prepare = prepare([
    { ...base, marketId: 2, delta: '-1', price: '50000000000' }, { ...hedge, delta: '1' },
  ], '0');
  h.backend.placePerpOrder.confirm = () => ({ filled: '1', state_seq: '8' });
  await h.run('placePerpOrder', { ...order, side: 'sell', market_id: 2, size: '1', price: '5000000000' });
  assert.match(summary(h.prompts[1])['BTC-USD'], /Buy 0.00000001 BTC/);
});

test('only a full reduce-only close can unwind a different hedge after the ratio moves', async (t) => {
  const h = harness(t);
  const fills = [{ ...base, before: '-100000000' }, { ...hedge, before: '4000000', delta: '-4000000' }];
  const close = { ...order, reduce_only: true };
  const review = { ...trade, fills, fee: { asset, atoms: '800000' } };
  h.backend.placePerpOrder.prepare = ({ params }) => ({ params, review, commitment });
  await assert.rejects(h.run('placePerpOrder'), mismatch);
  await h.run('placePerpOrder', close);
  assert.match(h.prompts[0].lines.at(-1), /closes both positions in full/);
  const rows = summary(h.prompts[0]);
  assert.match(rows['Fee rate'], /4000 USD/);
  assert.match(rows['BTC position'], /long 0.04 to flat/);
  fills[1].before = '5000000';
  await assert.rejects(h.run('placePerpOrder', close), mismatch);
  fills[1].before = '4000000';
  fills[1].aggressor = false;
  await assert.rejects(h.run('placePerpOrder', close), mismatch);
  review.fee.atoms = '600000';
  await h.run('placePerpOrder', close);
  assert.match(summary(h.prompts[1])['Fee rate'], /3000 USD/);
});

test('collateral approvals show the change, the splice epoch, exact pledge heights and the exit wait', async (t) => {
  const h = harness(t);
  for (const name of ['openPerpAccount', 'splicePerpAccount', 'pledgePerpBtc', 'exitPerpAccount']) await h.run(name);
  const [open, splice, lock, exit] = h.prompts.map(summary);
  assert.match(open['Deposit into vault'], /12345 atoms/);
  assert.match(splice['Withdraw from vault'], /12345 atoms/);
  assert.equal(splice['Next funding epoch'], '4');
  assert.match(lock['Collateral locked'], /50000 sats/);
  assert.match(lock['Bitcoin heights'], /4312.*5032.*5320/);
  assert.match(h.prompts[2].lines.at(-1), /locked.*seized.*30 to 32 days/);
  assert.match(exit.Action, /unilateral exit/);
  assert.match(h.prompts[3].lines.at(-1), /120 Sequentia blocks.*extend the wait/);
});

test('private reads are silent and project only validated wallet data', async (t) => {
  const h = harness(t);
  for (const [name, [params, expected]] of Object.entries(reads)) {
    assert.deepEqual(await h.run(name), expected);
    assert.deepEqual(h.prepares.at(-1), { origin, method: name, params });
  }
  h.backend.getPerpAccount = () => ({
    ...account, settle: { ...account.settle, ...privateData },
    positions: account.positions.map((position) => ({ ...position, ...privateData })),
  });
  assert.deepEqual(await h.run('getPerpAccount'), account);
  h.backend.getFeeCreditStatus = () => ({ ...credits, asset });
  await assert.rejects(h.run('getFeeCreditStatus'), failed);
  assert.equal((await h.run('getFeeCreditStatus', { asset: asset.toUpperCase() })).asset, asset);
  h.backend.getFeeCreditStatus = () => ({ ...credits, availableAtoms: 1.5 });
  await assert.rejects(h.run('getFeeCreditStatus'), failed);
  h.backend.getPerpAccount = () => ({ ...account, positions: [...account.positions, ...account.positions] });
  await assert.rejects(h.run('getPerpAccount'), failed);
  h.backend.getPerpAccount = () => { h.ctx.connected = false; return account; };
  await assert.rejects(h.run('getPerpAccount'), disconnected);
  assert.deepEqual(h.prompts, []);
  assert.deepEqual(h.confirms, []);
});

test('invalid inputs never open the wallet, ask for a quote or prompt', async (t) => {
  const h = harness(t);
  const bad = [null, 1, 1.1, 1n, true, [], {}, '', ' 1', '1 ', '1.0', '1e6', '01', '-0', '0', '-1', '+1', '18446744073709551616', '1'.repeat(500)];
  for (const v of bad) {
    await assert.rejects(h.run('openPerpAccount', { asset, amount: v }), invalid);
    await assert.rejects(h.run('dexFillPayLock', { ...spot, takeBase: v, paylock }), invalid);
    await assert.rejects(h.run('placePerpOrder', { ...order, size: v }), invalid);
  }
  for (const v of ['btc', 'BTC ', 'oamp:' + asset, asset + 'x', asset.slice(1), [asset], 12, null]) {
    await assert.rejects(h.run('getFeeCreditStatus', { asset: v }), invalid);
  }
  for (const params of [
    null, [], {}, { ...spot, paylock, quote: asset }, { ...spot, paylock, base: 'BTC' },
    { ...spot, paylock, offerId: 'offer\nplease' }, { ...spot, paylock, pset: 'data' },
    { ...spot, paylock, paylock_covenant: covenant }, { ...spot, paylock: { ...paylock, priceSat: '2100000000000001' } },
    { ...spot, paylock_covenant: { ...covenant, priceSat: '1001' } },
    { ...spot, paylock_covenant: { ...covenant, priceSatDen: '0' } },
    { ...spot, paylock_covenant: { ...covenant, minLot: '1' } },
    { ...spot, paylock_covenant: { ...covenant, bond: { asset: 'BTC', atoms: '1' } } },
  ]) await assert.rejects(h.run('dexFillPayLock', params), invalid);
  await assert.rejects(h.run('dexSwapConfidentialBtc', { ...spot, paylock_covenant: covenant }), invalid);
  await assert.rejects(h.run('dexSwapConfidentialBtc', { ...spot, paylock: { ...paylock, feeMode: 'SEQ_DRIP' } }), invalid);
  for (const patch of [
    { market_id: 0 }, { market_id: 25 }, { market_id: '1' }, { side: 'short' }, { leverage: 26 },
    { price: 1 }, { price_decimals: 8 }, { priced_in: asset }, { size: '10000000000000001' },
    { rest: true }, { reduce_only: 'false' }, { fills: [base] }, { digest: commitment },
  ]) await assert.rejects(h.run('placePerpOrder', { ...order, ...patch }), invalid);
  await assert.rejects(h.run('splicePerpAccount', { ...change, direction: 'exit' }), invalid);
  await assert.rejects(h.run('pledgePerpBtc', { sats: '49999' }), invalid);
  await assert.rejects(h.run('exitPerpAccount', { wait: 0 }), invalid);
  assert.equal(h.checks, 0);
  assert.deepEqual(h.prepares, []);
  assert.deepEqual(h.prompts, []);
});

test('mismatched terms, leg, hedge, cap, role, fee or vault state are refused before approval', async (t) => {
  const h = harness(t);
  const badQuote = async (method, review, params = all[method][0], quoted = params) => {
    h.backend[method].prepare = () => ({ params: quoted, review, commitment });
    await assert.rejects(h.run(method, params), mismatch);
  };
  await badQuote('dexFillPayLock', swap, { ...spot, paylock }, { ...spot, paylock, takeBase: '1' });
  await badQuote('dexSwapConfidentialBtc', swap);
  await badQuote('dexFillPayLock', { ...swap, deadline: 1000 });
  await badQuote('openPerpAccount', state);
  await badQuote('pledgePerpBtc', { ...pledge, longstop: 5319 });
  await badQuote('splicePerpAccount', { ...state, funding_epoch: '18446744073709551615' });
  await badQuote('exitPerpAccount', { ...requests.exitPerpAccount[1], fee: { asset, atoms: '-1' } });
  for (const fills of [
    [], [base], [hedge, base], [base, base], [base, hedge, hedge], [base, { ...hedge, delta: '3000000' }],
    [base, { ...hedge, delta: '-2999999' }], [base, { ...hedge, marketId: 2 }],
    [{ ...base, delta: '-100000000' }, hedge], [{ ...base, aggressor: 'yes' }, hedge],
  ]) await badQuote('placePerpOrder', { ...trade, fills });
  await badQuote('placePerpOrder', { ...trade, fee: { asset, atoms: '1200000' } });
  await badQuote('placePerpOrder', trade, { ...order, price: '29999999999' });
  await badQuote('placePerpOrder', trade, { ...order, reduce_only: true });
  await badQuote('placePerpOrder', { ...trade, state_seq: '18446744073709551615' });
  await badQuote('placePerpOrder', { ...trade, extra: txid });
  assert.deepEqual(h.prompts, []);
  assert.deepEqual(h.confirms, []);
});

test('the approval binds the normalized payload, origin and wallet commitment', async (t) => {
  const h = harness(t);
  const raw = { ...change, asset: asset.toUpperCase() };
  h.decide = () => { raw.amount = '1'; return true; };
  await h.run('openPerpAccount', raw);
  assert.deepEqual(h.confirms[0].params, change);
  h.decide = null;
  await h.run('openPerpAccount');
  await h.run('openPerpAccount', raw);
  await h.run('openPerpAccount', change, { origin: 'https://other.example', connected: true });
  h.backend.openPerpAccount.prepare = ({ params }) => ({ params, review: requests.openPerpAccount[1], commitment: txid });
  await h.run('openPerpAccount');
  const digests = h.prompts.map((d) => d.digest);
  assert.equal(digests[0], digests[1]);
  assert.equal(new Set(digests).size, 4);
});

test('missing receipts, incomplete hooks and private engine errors cannot produce success or leak details', async (t) => {
  const h = harness(t);
  const hook = h.backend.placePerpOrder;
  hook.confirm = async () => ({ ...requests.placePerpOrder[2], ok: false });
  await assert.rejects(h.run('placePerpOrder'), failed);
  hook.confirm = async () => ({ filled: '1', state_seq: '8' });
  await assert.rejects(h.run('placePerpOrder'), failed);
  hook.confirm = async () => { throw new Error('private data'); };
  await assert.rejects(h.run('placePerpOrder'), (e) => e.code === failed.code && !e.message.includes('private data'));
  hook.prepare = async () => { throw Object.assign(new Error('private data'), unavailable); };
  await assert.rejects(h.run('placePerpOrder'), (e) => e.code === unavailable.code && !e.message.includes('private data'));
  hook.prepare = ({ params }) => ({ params, review: trade });
  await assert.rejects(h.run('placePerpOrder'), mismatch);
  assert.equal(h.prompts.length, 3);
  h.backend.dexFillPayLock.confirm = () => ({ ...pending, state: 'unknown' });
  await assert.rejects(h.run('dexFillPayLock'), failed);
  h.backend.openPerpAccount.confirm = () => ({ txid: privateData.pset });
  await assert.rejects(h.run('openPerpAccount'), failed);
  h.backend.exitPerpAccount.confirm = () => { throw Object.assign(new Error(privateData.seed), mismatch); };
  await assert.rejects(h.run('exitPerpAccount'), (e) => e.code === mismatch.code && !hidden.test(e.message));
  h.decide = () => { throw new Error(privateData.pset); };
  await assert.rejects(h.run('pledgePerpBtc'), (e) => e.code === failed.code && !hidden.test(e.message));
  assert.deepEqual(h.confirms, []);
});

test('confirmation refuses changes to either leg, commitment, prompt, wallet or session', async (t) => {
  for (const [change, error = mismatch] of [
    [(h, d) => { d.digest = txid; }],
    [(h, d) => { d.lines.pop(); }],
    [(h, d) => { d.origin = 'https://other.example'; }],
    [(h) => { h.plan.review.fills[0].price = '1'; }],
    [(h) => { h.plan.review.fills[1].before = '1'; }],
    [(h) => { h.plan.review.fills[1].price = 1n; }],
    [(h) => { h.plan.commitment = txid; }],
    [(h) => { h.plan.params.leverage = 1; }],
    [(h) => { h.backend.placePerpOrder.confirm = () => requests.placePerpOrder[2]; }],
    [(h) => { h.generation++; }],
    [(h) => { h.unlocked = false; }, locked],
    [(h) => { h.ctx.connected = false; }, disconnected],
    [(h) => { h.ctx.origin = 'https://other.example'; }, disconnected],
  ]) {
    const h = harness(t);
    h.decide = (display) => { change(h, display); return true; };
    await assert.rejects(h.run('placePerpOrder'), error);
    assert.deepEqual(h.confirms, []);
  }
});

test('HTTP requests preserve invalid parameters, bind the site and honor revocation during approval', async (t) => {
  const other = 'https://other.example';
  const h = harness(t, (h) => { delete h.backend.dexFillPayLock; });
  const port = await new Promise((resolve) => {
    const probe = http.createServer();
    probe.listen(0, '127.0.0.1', () => {
      const n = probe.address().port;
      probe.close(() => resolve(n));
    });
  });
  const srv = await startServer({ port, origins: [origin, other], stack: h.stack, datadir: h.datadir, version: 'test' });
  try {
    let session;
    const post = async (method, params, site = origin) => {
      const headers = { origin: site, 'content-type': 'application/json' };
      if (session) headers['x-sequentia-session'] = session;
      const response = await fetch(`http://127.0.0.1:${port}/v1/request`, {
        method: 'POST', headers, body: JSON.stringify({ method, params }),
      });
      return response.json();
    };
    session = (await post('connect')).result.session;
    assert.match(h.prompts[0].lines.join(' '), /fee credit balances and perpetuals account/);
    assert.equal((await post('getPerpAccount', {}, other)).code, 'no_session');
    assert.equal((await post('dexFillPayLock', { ...spot, paylock })).code, unavailable.code);
    assert.equal((await post('getPerpAccount', null)).code, invalid.code);
    assert.equal((await post('exitPerpAccount', 'exit')).code, invalid.code);
    assert.equal(h.prompts.length, 1);
    assert.deepEqual(h.prepares, []);
    assert.deepEqual(await post('getPerpAccount'), { result: account });
    h.decide = () => { srv.revoke(origin); return true; };
    assert.deepEqual(await post('exitPerpAccount'), { error: disconnected.message, code: 'no_session' });
    assert.equal(h.prompts.length, 2);
    assert.deepEqual(h.confirms, []);
  } finally { await srv.close(); }
});
