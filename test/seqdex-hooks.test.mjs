// The SeqDEX hooks (src/seqdex-hooks.mjs) behind the provider (src/seqdex-provider.mjs): a site asks,
// a venue quotes, and the wallet checks the quote with SWK's verifiers before the one approval and
// again after it. What is refused before any approval, what stops a signature once approved, and
// what never reaches the site.
//
// No build of SWK's verifiers is vendored here, so WASM below is the same integer rules written out
// (lwk_wollet/src/perp), held to the figures of lwk_wasm/src/perp.rs's own tests. Its
// signatures, digests and taproot scripts are stand-ins: they bind what they cover, no more.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { terminalApprover } from '../src/approve.mjs';
import { createSeqdexHooks, QUOTE_MS } from '../src/seqdex-hooks.mjs';
import { createSeqdexProvider } from '../src/seqdex-provider.mjs';
import { assetMeta, makeStack } from '../src/stack.mjs';

// ---- SWK's perpetuals ----
const sha = (...parts) => createHash('sha256').update(parts.map((p) => typeof p === 'string' ? p : JSON.stringify(p)).join('|')).digest('hex');
const abs = (n) => n < 0n ? -n : n;
const ceil = (n, d) => (n + d - 1n) / d;
const floor = (n, d) => n >= 0n ? n / d : -ceil(-n, d);
const must = (ok, why) => { if (!ok) throw new Error(why); };
const num = (s) => { must(typeof s === 'string' && String(BigInt(s)) === s, 'not a canonical decimal'); return BigInt(s); };
const unit = (decimals) => 10n ** BigInt(decimals);
const sign = (key, digest) => sha('signature', key, digest).repeat(2);
const FUND = 1n << 32n;
const DECIMALS = { 0: 8, 1: 8, 2: 6, 3: 8 };

const taken = (f) => {
  must(f.decimals === (DECIMALS[f.market_id] ?? f.decimals), 'market scale');
  must(num(f.delta) !== 0n && num(f.price) > 0n, 'quantity or price');
  return f.role === 'maker' ? 0n : ceil(abs(num(f.delta)) * num(f.price), unit(f.decimals));
};
function minimumFee(fills, scale) {
  const charge = (n) => n / BigInt(scale) * 2n / 10000n;
  must(fills.length && new Set(fills.map((f) => f.market_id)).size === fills.length, 'duplicate market');
  const all = fills.map(taken);
  const paired = fills.length === 2 && fills.some((f) => f.market_id === 0) && num(fills[0].delta) * num(fills[1].delta) < 0n;
  return paired ? charge(all[0] > all[1] ? all[0] : all[1]) : all.reduce((sum, n) => sum + charge(n), 0n);
}
function hedgeOf(q, base, btc, decimals) {
  const n = abs(q) * base * 10n ** 8n, d = btc * unit(decimals), h = (2n * n + d) / (2n * d);
  return q > 0n ? -h : h;
}
const total = (s) => num(s.trader) + num(s.reserve) + num(s.fees) + num(s.release_bond);
function validate(s, sum, feeFloor) {
  must([s.trader, s.reserve, s.fees, s.release_bond].every((n) => num(n) >= 0n) && total(s) === num(sum) && total(s) > 0n && num(s.fees) >= num(feeFloor), 'portfolio');
  must(s.pledge ? num(s.release_bond) >= num(s.pledge.b_rel_min_atoms) : s.release_bond === '0', 'release bond');
  must(s.positions.every((p, i) => !i || s.positions[i - 1].market_id < p.market_id), 'position order');
}
const pnlOf = (p, mark, funding, decimals) =>
  floor(num(p.quantity) * ((num(mark) - num(p.entry_price)) * FUND - (num(funding) - num(p.entry_funding))), unit(decimals) * FUND);
function apply(s, step, scale) {
  validate(s, String(total(s)), '0');
  must(step.time >= s.state_time_s && step.height >= s.min_seq_height && step.aux_prices.length === s.aux.length, 'transition');
  must(num(step.fee) >= minimumFee(step.fills, scale) && num(step.fee) <= num(s.trader), 'fee');
  const slots = new Map(s.positions.map((p) => [p.market_id, p]));
  let realized = num(s.realized_pnl_usd);
  for (const f of step.fills) {
    const old = slots.get(f.market_id), fresh = { market_id: f.market_id, quantity: f.delta, entry_price: f.price, entry_funding: f.funding };
    if (!old) { slots.set(f.market_id, fresh); continue; }
    const had = num(old.quantity), q = had + num(f.delta), less = q * had > 0n && abs(q) < abs(had);
    realized += pnlOf(less ? { ...old, quantity: String(-num(f.delta)) } : old, f.price, f.funding, f.decimals);
    if (q === 0n) slots.delete(f.market_id);
    else slots.set(f.market_id, { ...(less ? old : fresh), quantity: String(q) });
  }
  return { ...s, state_seq: String(num(s.state_seq) + 1n), state_time_s: step.time, min_seq_height: step.height,
    trader: String(num(s.trader) - num(step.fee)), fees: String(num(s.fees) + num(step.fee)), realized_pnl_usd: String(realized),
    aux: s.aux.map((a, i) => ({ ...a, price: step.aux_prices[i] })), positions: [...slots.values()].sort((a, b) => a.market_id - b.market_id) };
}
function verifyCross(step, opening) {
  const legs = (fills) => {
    must(fills.length === 2 && fills.filter((f) => f.market_id === 0).length === 1, 'cross legs');
    return fills[0].market_id ? fills : [fills[1], fills[0]];
  };
  let [a, b] = legs(step.fills);
  if (opening) {
    const [x, y] = legs(opening);
    must(x.market_id === a.market_id && num(x.delta) === -num(a.delta) && num(y.delta) === -num(b.delta), 'cross close');
    a = x; b = y;
  }
  must(num(b.delta) === hedgeOf(num(a.delta), num(a.price), num(b.price), a.decimals), 'BTC hedge');
}
function evaluate(risk, s, kind) {
  validate(s, risk.settle_total, risk.fee_floor);
  must(risk.aux.length === s.aux.length && (!risk.btc_credit_active || s.pledge), 'collateral descriptor');
  const at = (id) => { const m = risk.markets.find((x) => x.median.market.market_id === id); must(m, 'missing market'); return m; };
  let pnl = num(s.realized_pnl_usd), im = 0n, mm = 0n, penalty = 0n;
  for (const p of s.positions) {
    const m = at(p.market_id), d = m.median.market.decimals, n = ceil(abs(num(p.quantity)) * num(m.median[kind]), unit(d));
    const charge = (bps) => ceil(n * BigInt(bps), 10000n);
    pnl += pnlOf(p, m.median[kind], m.median.funding, d);
    im += charge(m.imr_bps * (m.median.flags & 1 ? 1 : 2)); mm += charge(m.mmr_bps); penalty += charge(m.liq_pen_bps);
  }
  let raw = 0n, initial = pnl, maintenance = pnl;
  const credit = (balance, price, d, init, maint) => {
    const v = num(balance) * num(price);
    raw += v / unit(d); initial += v * BigInt(init) / (unit(d) * 10000n); maintenance += v * BigInt(maint) / (unit(d) * 10000n);
  };
  credit(s.trader, risk.settle_scale, 0, 10000, 10000);
  s.aux.forEach((c, i) => { const a = risk.aux[i]; credit(c.balance, at(a.market_id).median[kind], a.decimals, a.init_weight_bps, a.maint_weight_bps); });
  if (risk.btc_credit_active) credit(s.pledge.v_btc_sat, at(0).median[kind], 8, 9000, 9500);
  const out = { pnl, raw_collateral: raw, raw_equity: raw + pnl, initial_equity: initial, maintenance_equity: maintenance, im, mm, penalty };
  return Object.fromEntries(Object.entries(out).map(([k, v]) => [k, String(v)]));
}
function admit(risk, s, step) {
  const next = apply(s, step, risk.settle_scale), held = (x, id) => num(x.positions.find((p) => p.market_id === id)?.quantity ?? '0');
  let increasing = false;
  for (const f of step.fills) {
    const leaf = risk.markets.find((m) => m.median.market.market_id === f.market_id).median;
    must(f.decimals === leaf.market.decimals && f.funding === leaf.funding, 'fill basis');
    const a = held(s, f.market_id), b = held(next, f.market_id);
    if (b === 0n || (a * b > 0n && abs(b) < abs(a))) continue;
    must(!(leaf.flags & 2), 'halted exposure');
    increasing = true;
  }
  const v = evaluate(risk, next, 'mark');
  must(num(v.raw_collateral) <= 10n * num(risk.liq_bond_atoms) * num(risk.settle_scale), 'admission limits');
  must(!increasing || num(v.initial_equity) >= num(v.im), 'admission limits');
  return next;
}
const rootOf = ({ leaf, siblings }) => siblings.reduce((node, s, bit) => leaf.market.market_id & (1 << bit) ? sha(s, node) : sha(node, s), sha(leaf));
function verifyQuorum({ committee, attestations, time_floor: floorS }) {
  must(committee.length === 7 && attestations.length === 5, 'quorum');
  const times = attestations.map((a) => a.message.time);
  attestations.forEach((a, i) => {
    must((!i || attestations[i - 1].signer < a.signer) && committee[a.signer] === a.message.key, 'oracle signer');
    must(a.signature === sign(a.message.key, sha(a.message)), 'oracle signature');
  });
  must(Math.min(...times) >= floorS && Math.max(...times) - Math.min(...times) <= 120, 'oracle synchronization');
  return attestations.map((a) => a.message.markets_root);
}
const digestOf = (s, genesis, vaultId, epoch) => sha('state', s, genesis, vaultId, epoch);
const scriptOf = (vault) => '5120' + sha('taproot', vault);
const J = JSON.parse;
const WASM = {
  perpMinimumFee: (fills, scale) => String(minimumFee(J(fills), scale)),
  perpValidatePortfolio: (s, sum, feeFloor) => validate(J(s), sum, feeFloor),
  perpAdmit: (risk, s, step) => JSON.stringify(admit(J(risk), J(s), J(step))),
  perpEvaluate: (risk, s, kind) => JSON.stringify(evaluate(J(risk), J(s), kind)),
  perpVerifyTransition: (s, next, step, scale) => must(JSON.stringify(apply(J(s), J(step), scale)) === next, 'transition'),
  perpVerifyCrossTransition: (s, next, step, scale, opening) => { verifyCross(J(step), J(opening)); WASM.perpVerifyTransition(s, next, step, scale); },
  perpPortfolioDigest: (s, genesis, vaultId, epoch) => digestOf(J(s), genesis, vaultId, epoch),
  perpVerifyPortfolioSignatures(s, genesis, vaultId, epoch, ...auths) {
    for (const a of auths.map(J)) must(a.signature === sign(a.key, digestOf(J(s), genesis, vaultId, epoch)), 'state signature');
  },
  perpVerifyMarket(quorum, expected, proofs) {
    const roots = verifyQuorum(J(quorum)), set = J(proofs), market = J(expected);
    set.forEach((p, i) => must(JSON.stringify(p.leaf.market) === expected && rootOf(p) === roots[i], 'market proof'));
    const median = (k) => set.map((p) => num(p.leaf[k])).sort((a, b) => a < b ? -1 : a > b ? 1 : 0)[2].toString();
    const most = (bit) => set.filter((p) => p.leaf.flags & bit).length >= 3 ? bit : 0;
    return JSON.stringify({ market, mark: median('mark'), twap60: median('twap60'), funding: median('funding'), flags: most(1) | most(2) });
  },
  perpVaultSpendInfo: (vault) => JSON.stringify({ script_pubkey: scriptOf(J(vault)) }),
  perpRegisterPledge(registration) {
    const r = J(registration), usd = num(r.coin.value) * num(r.initial_price) / 10n ** 8n;
    must(r.coin.script_pubkey === scriptOf(r.vault), 'funding script');
    must(num(r.coin.value) >= 50000n && r.vault.h_btc_longstop - r.h_fund >= 4320 && r.vault.h_btc_longstop - r.h_fund <= 4608, 'pledge');
    const least = ceil(usd, 10n) > 10n ** 10n ? ceil(usd, 10n) : 10n ** 10n;
    return JSON.stringify({ vault: r.vault, token_asset: sha('receipt', r.vault.reg_outpoint), v_btc_sat: r.coin.value, btc_outpoint: r.btc_outpoint,
      clearing_btc_spk: r.clearing_btc_spk, h_fund: r.h_fund, b_rel_min_atoms: String(ceil(least, num(r.settle_scale))), q_vault_btc: scriptOf(r.vault).slice(4) });
  },
  perpValidatePledge: (pledge) => JSON.stringify({ hash: sha(J(pledge)) }),
};

// ---- a wallet, its venue, its sellers and a site ----
const SITE = 'https://dex.example';
const TIME = 1_798_000_000;
const USDC = 'ab'.repeat(32), GOLD = 'cd'.repeat(32), CREDIT = 'ef'.repeat(32), TXID = '34'.repeat(32);
const key = (n) => n.toString(16).padStart(2, '0').repeat(32);
const COMMITTEE = [1, 2, 3, 4, 5, 6, 7].map(key);
const TRADER = key(8), CLEARING = key(9), VAULT = '12'.repeat(32), GENESIS = '77'.repeat(32);
const PSET = 'cHNldP8BSecretPset', BLINDING = 'blinding-key-of-the-wallet';
const PRIVATE = /cHNldP8|blinding-key|abandon abandon/;
const METHODS = ['dexFillPayLock', 'dexSwapConfidentialBtc', 'getFeeCreditStatus', 'getPerpAccount', 'openPerpAccount',
  'placePerpOrder', 'splicePerpAccount', 'pledgePerpBtc', 'exitPerpAccount'];
const FEATURES = ['paylock', 'confidential-btc', 'fee-credit', 'perp-vault', 'perp-btc-pairs'];
const MARKETS = [[0, 8, 250, 125, 50], [1, 8, 400, 200, 60], [2, 6, 500, 250, 75]]
  .map(([market_id, decimals, imr_bps, mmr_bps, liq_pen_bps]) => ({ market_id, base: key(20 + market_id), quote: key(19), decimals, imr_bps, mmr_bps, liq_pen_bps }));
const MARKS = { 0: '10000000000000', 1: '300000000000', 2: '50000000000' };
const mismatch = { code: 'SEQDEX_MISMATCH' }, failed = { code: 'SEQDEX_FAILED' }, unavailable = { code: 'SEQDEX_UNAVAILABLE' };
const unsigned = { code: 'SEQDEX_MISMATCH', message: /Nothing was signed/ };
const declined = { code: 'rejected', message: 'the user rejected the request' }, locked = { message: 'the wallet is locked' };
const unsure = { code: 'SEQDEX_FAILED', message: /Check your wallet/ };
const coded = (code, message = PSET) => Object.assign(new Error(message), { code });

// Five signers' roots over the same 256 slots, and the openings of the markets asked for.
function oracle({ time = TIME, flags = 1 } = {}) {
  const leaves = MARKETS.map(({ market_id, base, quote, decimals }) =>
    ({ market: { market_id, base, quote, decimals }, mark: MARKS[market_id], twap60: MARKS[market_id], funding: '0', flags }));
  const levels = [Array.from({ length: 256 }, (_, i) => leaves[i] ? sha(leaves[i]) : key(0))];
  while (levels.at(-1).length > 1) levels.push(levels.at(-1).flatMap((n, i, all) => i % 2 ? [] : [sha(n, all[i + 1])]));
  const proof = (id) => ({ leaf: leaves[id], siblings: levels.slice(0, 8).map((l, bit) => l[(id >> bit) ^ 1]) });
  const attestations = [0, 1, 3, 4, 6].map((signer) => {
    const message = { key: COMMITTEE[signer], time, markets_root: levels[8][0], seq_no: '42', beacon: key(30) };
    return { signer, message, signature: sign(message.key, sha(message)) };
  });
  return structuredClone({ attestations, proofs: [0, 1, 2].map((id) => Array(5).fill(proof(id))) });
}

const order = { market_id: 1, side: 'buy', type: 'market', size: '100000000', priced_in: 'BTC', price: '31000000000',
  price_decimals: 12, rest: false, reduce_only: false, leverage: 10 };
const usdOrder = { ...order, priced_in: 'USD', price: '310000000000', price_decimals: 8 };
const fill = (market_id, delta, price = MARKS[market_id], role = 'taker') => ({ market_id, decimals: DECIMALS[market_id], delta, price, role, funding: '0' });
const PAIR = [fill(1, '100000000'), fill(0, '-3000000')];
const spot = { base: GOLD, quote: 'BTC', offerId: 'offer-1', side: 'buy', takeBase: '10000' };
const paylock = { priceSat: '1000', feeMode: 'PREPAID_CREDIT' };
const covenant = { ...paylock, priceSatNum: '1', priceSatDen: '10', minLot: '6000', bond: { asset: GOLD, atoms: '10' } };
const ASKS = {
  dexFillPayLock: { ...spot, paylock }, dexSwapConfidentialBtc: { ...spot, paylock, side: 'sell' },
  getFeeCreditStatus: { asset: 'BTC' }, getPerpAccount: {}, openPerpAccount: { asset: USDC, amount: '5000000000' },
  placePerpOrder: order, splicePerpAccount: { direction: 'withdraw', asset: USDC, amount: '1000000000' },
  pledgePerpBtc: { sats: '1000000' }, exitPerpAccount: {},
};
const SIGNS = METHODS.filter((m) => !/^get/.test(m));
const PERPS = METHODS.filter((m) => /Perp/.test(m));
const COSIGNED = ['openPerpAccount', 'splicePerpAccount', 'placePerpOrder'];

const STATE = { state_seq: '7', state_time_s: TIME - 600, min_seq_height: 900, trader: '5000000000', reserve: '5000000000', fees: '0',
  release_bond: '0', realized_pnl_usd: '0', aux: [], pledge: null, positions: [] };
function vaultOf(state = {}, more = {}) {
  const v = { vault_id: VAULT, epoch: '3', settle_asset: USDC, fee_floor: '0', liq_bond_atoms: '10000000000', aux: [], btc_credit_active: false,
    trader_key: TRADER, clearing_key: CLEARING, cross_openings: [], secret: BLINDING, ...more, state: { ...STATE, ...state } };
  const digest = digestOf(v.state, GENESIS, v.vault_id, v.epoch);
  return { ...v, settle_total: String(total(v.state)), signatures: { trader: sign(TRADER, digest), clearing: sign(CLEARING, digest) } };
}
const held = (...positions) => positions.map(([market_id, quantity, entry_price = MARKS[market_id]]) => ({ market_id, quantity, entry_price, entry_funding: '0' }));

// What an honest venue answers. `w.tamper` may change it before the wallet sees it.
function venueQuote({ method, params: p }) {
  const transaction = { kind: method, pset: PSET, blinding: BLINDING, fee: { asset: USDC, atoms: '200' } };
  const clock = { time: TIME, height: 1000 };
  switch (method) {
    case 'placePerpOrder': {
      const q = BigInt(p.size) * (p.side === 'buy' ? 1n : -1n), fills = [fill(p.market_id, String(q))];
      if (p.priced_in === 'BTC') fills.push(fill(0, String(hedgeOf(q, BigInt(MARKS[p.market_id]), BigInt(MARKS[0]), DECIMALS[p.market_id]))));
      return { step: { ...clock, fills, aux_prices: [], fee: String(minimumFee(fills, 100)) }, oracle: oracle(), secret: BLINDING };
    }
    case 'openPerpAccount':
      return { vault_id: VAULT, trader_key: TRADER, clearing_key: CLEARING, reserve: '4000000000', liq_bond_atoms: '10000000000', ...clock, transaction };
    case 'pledgePerpBtc':
      return { btc_vault: { vault_id: VAULT, reg_outpoint: { txid: key(40), vout: 0 }, trader: TRADER, clearing: CLEARING, oracles: COMMITTEE, h_rel: key(41), h_btc_longstop: 5400 },
        btc_outpoint: { txid: key(42), vout: 1 }, clearing_btc_spk: '51', h_fund: 1000, transaction: { ...transaction, btcFee: '140', height: 1000 }, oracle: oracle() };
    default: return { ...clock, transaction, oracle: oracle() };
  }
}
const KINDS = { openPerpAccount: ['open'], splicePerpAccount: ['deposit', 'withdraw'], pledgePerpBtc: ['pledge'], exitPerpAccount: ['exit'] };

// What the seller's transactions really say, as SWK's verifier would read them.
function swapFacts({ method, params: p }) {
  const t = p.paylock || p.paylock_covenant, c = p.paylock_covenant, secret = method === 'dexSwapConfidentialBtc';
  return { side: p.side, base: p.base, atoms: p.takeBase, price_sat: t.priceSat, fee_mode: t.feeMode, confidential: secret,
    floor: 1000, deadline: 1012, btc_fee_sats: '120', fee: { asset: GOLD, atoms: '20' }, unblinded: BLINDING,
    ...(t.feeMode === 'PREPAID_CREDIT' ? { credit: { asset: CREDIT, atoms: t.priceSat } } : { drip_atoms: '2' }),
    ...(c ? { covenant: { price_num: c.priceSatNum, price_den: c.priceSatDen, min_lot: c.minLot, bond: c.bond } } : {}),
    ...(secret ? { supervised: false } : {}) };
}

// `w.calls` records what reached a signature or the network. `w.during` runs while the approval is
// open and answers whether the person approves. A kept step moves the wallet's own vault on.
// `bare` hands the provider the methods alone, so that only the hooks watch the session.
function wallet({ vault = vaultOf(), deps: more = {}, ttlMs, bare = false } = {}) {
  const w = { vault, session: 'wallet-1/unlock-1', clock: TIME * 1000, shown: [], calls: [], quotes: 0,
    tamper: (q) => q, facts: (f) => f, during: () => true, afterCosign: () => {} };
  const desk = () => ({
    quote: async (ask) => { w.quotes++; return w.tamper({ offer: ask.params.offerId, pset: PSET, blinding: BLINDING }); },
    verify: async (ask) => w.facts(swapFacts(ask)),
    commit: async ({ operation, live }) => { live(); w.calls.push(['commit', operation]); return { swapId: TXID, state: 'pending', pset: PSET }; },
  });
  w.policy = { genesis: GENESIS, height: 1000, committee: COMMITTEE, markets: MARKETS,
    settlement_assets: [{ id: USDC, ticker: 'USDC', precision: 6 }, { id: GOLD, ticker: 'USDC.e', precision: 6 }] };
  w.deps = {
    session: () => w.session, meta: assetMeta(), now: () => w.clock, ttlMs, wasm: WASM, paylock: desk(), confidential: desk(),
    credits: { assetOf: async () => CREDIT, balance: async () => ({ available: '2500', locked: '1000', mnemonic: 'abandon abandon' }) },
    perp: {
      policy: async () => w.policy,
      vault: async () => w.vault,
      traderKey: async () => TRADER,
      quote: async (ask) => { w.quotes++; return w.tamper(venueQuote(ask)); },
      verifyTransaction: async ({ kind, transaction: t }) => {
        must(KINDS[t.kind].includes(kind), 'the transaction does something else');
        return { fee: t.fee, pset: t.pset, ...(kind === 'pledge' ? { btc_fee_sats: t.btcFee, fund_height: t.height } : {}) };
      },
      cosign: async ({ operation, live }) => {
        live();
        w.calls.push(['cosign', operation]);
        w.afterCosign();
        return { trader: sign(operation.trader_key, operation.digest), clearing: sign(operation.clearing_key, operation.digest) };
      },
      commit: async ({ operation, signatures, live }) => {
        if (operation.kind !== 'step') live();
        w.calls.push(['commit', operation]);
        if (operation.kind !== 'step') return { txid: TXID, pset: PSET };
        w.vault = { ...w.vault, state: operation.state, signatures };
        return { state_seq: operation.state.state_seq, pset: PSET };
      },
    },
    ...more,
  };
  w.hooks = createSeqdexHooks(w.deps);
  const { unlocked, walletGen, ...methods } = w.hooks;
  w.site = { origin: SITE, connected: true };
  w.providerDeps = {
    backend: bare ? methods : w.hooks, meta: assetMeta(), notConnected: () => coded('no_session', 'not connected'),
    approver: { ask: async (display) => { w.shown.push(display); return w.during(display); } },
  };
  w.provider = createSeqdexProvider(w.providerDeps);
  w.ask = (method, params = ASKS[method], site = w.site) => w.provider.request(method, params, site);
  w.kinds = () => w.calls.map(([kind]) => kind);
  // A refusal with no approval and no signature, whose message gives nothing private away.
  w.refused = async (method, params, code) => {
    await assert.rejects(w.ask(method, params), (e) => {
      assert.doesNotMatch(e.message, PRIVATE);
      assert.ok(code ? e.code === code.code : /^SEQDEX_(MISMATCH|FAILED)$/.test(e.code), method + ': ' + e.code + ' ' + e.message);
      return true;
    });
    assert.deepEqual([w.shown, w.calls], [[], []], 'refused before the approval');
  };
  return w;
}
// The hook's own reason, which the provider does not pass on.
const reason = (w, method, why, params = ASKS[method]) => assert.rejects(w.hooks[method].prepare({ origin: SITE, method, params }), { message: why });
const walletFor = (method, more = {}) => wallet({ ...(method === 'openPerpAccount' ? { vault: null } : {}), ...more });
const rowsOf = (d) => Object.fromEntries(d.lines.map((l) => [l.slice(0, l.indexOf(': ')), l.slice(l.indexOf(': ') + 2)]));
const patch = (fn) => (q) => { const c = structuredClone(q); fn(c); return c; };
const settled = (ps) => Promise.allSettled(ps).then((rs) => rs.map((r) => r.status === 'fulfilled' ? 'done' : r.reason.code));

test('the verifiers used here count as SWK does', () => {
  // The figures of lwk_wasm/src/perp.rs's tests.
  const f = (market_id, delta, price) => ({ market_id, decimals: 8, delta, price, role: 'taker', funding: '0' });
  const a = f(1, '100000000', '100000000'), b = f(0, '-50000000', '200000000');
  const fee = (fills, scale = '1') => WASM.perpMinimumFee(JSON.stringify(fills), scale);
  assert.equal(fee([a, b]), '20000');
  assert.equal(fee([a, b], '100'), '200');
  assert.equal(fee([a, f(0, '50000000', '200000000')]), '40000');
  assert.equal(fee([f(1, '-100000000', '9999'), f(0, '50000000', '20000')]), '2');
  assert.throws(() => fee([a, a]));
  assert.deepEqual([hedgeOf(1n, 1n, 2n, 8), hedgeOf(-1n, 1n, 2n, 8), hedgeOf(1n, 1n, 3n, 8)], [-1n, 1n, 0n]);

  const s = { ...STATE, state_seq: '9007199254740993', state_time_s: TIME, min_seq_height: 1, trader: '100', reserve: '900' };
  const step = (fills, n) => ({ time: TIME, height: 2, fills, aux_prices: [], fee: n });
  const fills = [f(1, '100000000', '100000'), f(0, '-50000000', '200000')], open = step(fills, '20');
  const next = apply(s, open, '1');
  assert.deepEqual([next.state_seq, next.trader, next.positions[0].quantity], ['9007199254740994', '80', '-50000000']);
  assert.throws(() => apply(s, step(fills, '19'), '1'));
  const close = step([f(0, '50000000', '240000'), f(1, '-100000000', '110000')], '24'), closed = apply(next, close, '1');
  assert.deepEqual([closed.positions, closed.realized_pnl_usd], [[], '-10000']);
  verifyCross(open, null);
  verifyCross(close, fills);
  assert.throws(() => verifyCross(close, null));
});

test('every method and feature is backed, each only with all it needs', async () => {
  const w = wallet();
  assert.deepEqual([...w.provider.methods].sort(), [...METHODS].sort());
  assert.deepEqual(w.provider.features, FEATURES);
  assert.deepEqual(Object.keys(w.hooks).sort(), [...METHODS, 'unlocked', 'walletGen'].sort());
  assert.ok(Object.isFrozen(w.hooks));
  assert.deepEqual([w.hooks.unlocked(), w.hooks.walletGen()], [true, w.session]);
  const methods = (deps) => wallet({ deps }).provider.methods;
  const without = (o, name) => ({ ...o, [name]: undefined });
  const noPerps = (deps, why) => assert.ok(!methods(deps).some((m) => PERPS.includes(m)), why);
  // One verifier missing and none of the vault's methods is offered.
  for (const name of Object.keys(WASM)) noPerps({ wasm: without(WASM, name) }, name);
  for (const name of Object.keys(w.deps.perp)) noPerps({ perp: without(w.deps.perp, name) }, name);
  noPerps({ wasm: undefined }); noPerps({ perp: null });
  for (const name of ['quote', 'verify', 'commit']) {
    assert.ok(!methods({ paylock: without(w.deps.paylock, name) }).includes('dexFillPayLock'), name);
    assert.ok(!methods({ confidential: without(w.deps.confidential, name) }).includes('dexSwapConfidentialBtc'), name);
  }
  assert.deepEqual([...methods({ credits: undefined })].sort(), [...PERPS].sort());
  assert.ok(!methods({ credits: without(w.deps.credits, 'balance') }).includes('getFeeCreditStatus'));
  const none = wallet({ deps: { wasm: null, perp: null, paylock: null, confidential: null, credits: null } });
  assert.deepEqual([none.provider.methods, none.provider.features], [[], []]);
  for (const method of METHODS) await none.refused(method, undefined, unavailable);
  // Without the words of the approval there is no digest to hold it to: the reads are left.
  for (const meta of [undefined, null, {}, { name: () => '' }]) assert.deepEqual([...methods({ meta })].sort(), ['getFeeCreditStatus', 'getPerpAccount']);
  assert.throws(() => createSeqdexHooks({}), /session/);
  for (const ttlMs of [0, -1, NaN, Infinity, '1000', null]) assert.throws(() => createSeqdexHooks({ session: () => 1, ttlMs }), /ttlMs/);
  // One taken away later fails when it is called.
  for (const [method, desk, name] of [['dexFillPayLock', 'paylock', 'verify'], ['placePerpOrder', 'perp', 'policy'], ['exitPerpAccount', 'perp', 'verifyTransaction']]) {
    const gone = wallet();
    gone.deps[desk][name] = undefined;
    await gone.refused(method, undefined, failed);
  }
});

test('the happy path of every method, through the provider', async () => {
  const answers = {
    dexFillPayLock: { swapId: TXID, state: 'pending' }, dexSwapConfidentialBtc: { swapId: TXID, state: 'pending' },
    getFeeCreditStatus: { asset: 'BTC', creditAsset: CREDIT, availableAtoms: '2500', lockedAtoms: '1000' },
    getPerpAccount: { settle: { ticker: 'USDC', decimals: 6, balance: '5000000000' }, realized_pnl_usd: '0', btc_pledge: null, collateral: [], positions: [] },
    openPerpAccount: { txid: TXID }, placePerpOrder: { filled: '100000000', state_seq: '8' },
    splicePerpAccount: { txid: TXID }, pledgePerpBtc: { txid: TXID }, exitPerpAccount: { txid: TXID },
  };
  for (const method of METHODS) {
    const w = walletFor(method), signs = SIGNS.includes(method);
    const a = await w.ask(method);
    assert.deepEqual(a, answers[method], method);
    assert.equal(w.shown.length, signs ? 1 : 0, 'one approval for a change, none for a read');
    assert.equal(w.quotes, signs ? 1 : 0, 'the quote that was approved is the one used');
    assert.deepEqual(w.kinds(), !signs ? [] : COSIGNED.includes(method) ? ['cosign', 'commit'] : ['commit'], method);
    assert.doesNotMatch(JSON.stringify([a, w.shown]), PRIVATE, method);
  }
});

test('the daemon and its terminal: nothing is signed until the owner types yes', async (t) => {
  const w = wallet();
  const datadir = fs.mkdtempSync(path.join(os.tmpdir(), 'sequentia-connect-hooks-'));
  const input = new PassThrough(), output = new PassThrough(), approver = terminalApprover({ input, output, timeoutMs: 5000 });
  t.after(() => { approver.close(); fs.rmSync(datadir, { recursive: true, force: true }); });
  const core = { ncall: async (m) => { if (m === 'dumpassetlabels') return { tUSD: USDC }; throw new Error('not needed'); } };
  w.deps.meta = assetMeta({ core });
  const stack = makeStack({ cfg: {}, core, lightning: [], seqdex: createSeqdexHooks(w.deps), approver, datadir, version: 'test' });
  const caps = await stack.handle('getCapabilities', {}, { origin: SITE, connected: false });
  for (const m of METHODS) assert.ok(caps.methods.includes(m), m);
  for (const f of FEATURES) assert.ok(caps.features.includes(f), f);
  let shown = '';
  output.on('data', (d) => { shown += d; });
  const answer = async (word) => {
    shown = '';
    const result = stack.handle('placePerpOrder', order, w.site);
    result.catch(() => {});
    for (let i = 0; i < 500 && !shown.includes('Approve?'); i++) await new Promise((r) => setTimeout(r, 2));
    assert.match(shown, /Market: ETH-BTC/);
    assert.match(shown, /Trading fee: 0.006 tUSD \(600000 atoms\)/, 'the names and precisions of the daemon');
    assert.doesNotMatch(shown, PRIVATE);
    assert.deepEqual(w.calls, []);
    input.write(word + '\n');
    return result;
  };
  await assert.rejects(answer('no'), declined);
  assert.deepEqual(w.calls, []);
  assert.deepEqual(await answer('yes'), { filled: '100000000', state_seq: '8' });
  assert.deepEqual(w.kinds(), ['cosign', 'commit']);
});

test('an approval in other words than the hooks would show is refused', async () => {
  const w = wallet({ deps: { meta: assetMeta({ core: { ncall: async () => ({ GOLD }) } }) } });
  await assert.rejects(w.ask('dexFillPayLock'), unsigned);
  assert.deepEqual([w.shown.length, w.calls], [1, []]);
  // Names that are still loading are waited for, as the provider waits for them.
  const core = { ncall: async () => { await new Promise((r) => setTimeout(r, 20)); return { GOLD }; } };
  const slow = wallet({ deps: { meta: assetMeta({ core }) } });
  const provider = createSeqdexProvider({ ...slow.providerDeps, meta: assetMeta({ core }) });
  assert.deepEqual(await provider.request('dexFillPayLock', ASKS.dexFillPayLock, slow.site), { swapId: TXID, state: 'pending' });
  assert.match(rowsOf(slow.shown[0])['You receive'], / GOLD \(10000 atoms\)/);
});

test('a site that is not connected, or no longer, reaches no signature', async () => {
  for (const method of METHODS) {
    const w = walletFor(method);
    await assert.rejects(w.ask(method, undefined, { origin: SITE, connected: false }), { code: 'no_session' });
    assert.deepEqual([w.quotes, w.shown, w.calls], [0, [], []]);
  }
  for (const method of SIGNS) {
    const w = walletFor(method);
    w.during = () => { w.site.connected = false; return true; };
    await assert.rejects(w.ask(method), { code: 'no_session' });
    assert.deepEqual(w.calls, []);
  }
});

test('a BTC pair: one signature over both legs, one fee, and the figures of the verified state', async () => {
  const w = wallet();
  await w.ask('placePerpOrder');
  const rows = rowsOf(w.shown[0]);
  assert.equal(rows.Market, 'ETH-BTC');
  assert.equal(rows['ETH-USD'], 'Buy 1 ETH at 3000 USD (3000 USD, taker)');
  assert.equal(rows['BTC-USD'], 'Sell 0.03 BTC at 100000 USD (3000 USD, taker)');
  assert.equal(rows['Trading fee'], '600000 atoms of ' + USDC);
  assert.equal(rows['Fee rate'], '2 basis points on 3000 USD of taker volume');
  // 4999.4 USDC less 4% of 3000 USD and 2.5% of 3000 USD.
  assert.equal(rows['Available margin after'], '4804.4 USD');
  const [[, signed], [, kept]] = w.calls;
  assert.deepEqual(signed, kept);
  assert.equal(signed.digest, digestOf(signed.state, GENESIS, VAULT, '3'));
  assert.deepEqual(signed.state.positions.map((p) => [p.market_id, p.quantity]), [[0, '-3000000'], [1, '100000000']]);
  assert.deepEqual([signed.state.state_seq, signed.state.trader, signed.state.fees], ['8', '4999400000', '600000']);
});

test('a USD market: one leg, and a maker pays nothing', async () => {
  const w = wallet();
  assert.deepEqual(await w.ask('placePerpOrder', usdOrder), { filled: '100000000', state_seq: '8' });
  assert.equal('BTC-USD' in rowsOf(w.shown[0]), false);
  assert.deepEqual(w.calls[0][1].state.positions.map((p) => p.market_id), [1]);
  w.tamper = patch((q) => { q.step.fills[0].role = 'maker'; q.step.fee = '0'; });
  assert.deepEqual(await w.ask('placePerpOrder', { ...usdOrder, side: 'sell', price: '290000000000' }), { filled: '100000000', state_seq: '9' });
  assert.equal(rowsOf(w.shown[1])['Trading fee'], '0 atoms of ' + USDC);
});

test('the legs of a BTC pair are exactly the market and its opposite BTC hedge', async () => {
  const count = /needs its market and its BTC hedge/, first = /first leg is not the order/, slot = /must be BTC-USD/, sides = /opposite sides/;
  for (const [why, params, fills, said] of [
    ['same side', order, [PAIR[0], fill(0, '3000000')], sides],
    ['no hedge', order, [PAIR[0]], count],
    ['a hedge of nothing', order, [PAIR[0], fill(0, '0')], sides],
    ['the hedge in another market', order, [PAIR[0], fill(2, '-6000000')], slot],
    ['the legs swapped', order, [PAIR[1], PAIR[0]], first],
    ['the market twice', order, [PAIR[0], PAIR[0]], slot],
    ['a third leg', order, [...PAIR, fill(2, '1000000')], count],
    ['a hedge one satoshi short', order, [PAIR[0], fill(0, '-2999999')], /perpVerifyCrossTransition refused/],
    ['the other direction', order, [fill(1, '-100000000'), fill(0, '3000000')], first],
    ['a smaller fill', order, [fill(1, '50000000'), fill(0, '-1500000')], first],
    ['a hedge nobody asked for', usdOrder, PAIR, /one leg/],
    ['no legs', usdOrder, [], /one leg/],
    ['another size precision', usdOrder, [{ ...PAIR[0], decimals: 6 }], /size precision/],
    ['no role', usdOrder, [{ ...PAIR[0], role: 'free' }], /maker or taker/],
    ['a size that is no integer', usdOrder, [{ ...PAIR[0], delta: '1e8' }], /decimal integer string/],
    ['a size that is no string', usdOrder, [{ ...PAIR[0], delta: 100000000 }], /decimal integer string/],
  ]) {
    const w = wallet();
    w.tamper = patch((q) => { q.step.fills = fills; try { q.step.fee = String(minimumFee(fills, 100)); } catch {} });
    await assert.doesNotReject(w.refused('placePerpOrder', params), why);
    await reason(w, 'placePerpOrder', said, params);
  }
});

test('the fee is 2 basis points once, on the larger taker notional', async () => {
  // Both legs charged, an atom either way, and nothing.
  for (const fee of ['1200000', '600001', '599999', '0', '-1', '0600000', 600000]) {
    const w = wallet();
    w.tamper = patch((q) => { q.step.fee = fee; });
    await w.refused('placePerpOrder', order, mismatch);
    await reason(w, 'placePerpOrder', /2 basis points of the larger taker notional/);
  }
  const feeOf = async (spoil, { params = order, vault } = {}) => {
    const w = wallet(vault && { vault });
    w.tamper = patch(spoil);
    await w.ask('placePerpOrder', params);
    return [rowsOf(w.shown[0])['Trading fee'].split(' ')[0], w.calls[0][1].step.fee];
  };
  const roles = (base, btc, fee) => feeOf((q) => { q.step.fills[0].role = base; q.step.fills[1].role = btc; q.step.fee = fee; });
  assert.deepEqual(await roles('taker', 'maker', '600000'), ['600000', '600000']);
  assert.deepEqual(await roles('maker', 'taker', '600000'), ['600000', '600000']);
  assert.deepEqual(await roles('maker', 'maker', '0'), ['0', '0']);
  // Legs of different worth, as a pair closed after its ratio moved: max(3000, 4000) USD and not
  // the base leg, their sum or the smaller one.
  const opening = [fill(1, '100000000', '400000000000'), fill(0, '-4000000')];
  const vault = vaultOf({ positions: held([0, '-4000000'], [1, '100000000', '400000000000']) }, { cross_openings: [opening] });
  const params = { ...order, side: 'sell', price: '29000000000', reduce_only: true };
  const close = (fee, btcRole = 'taker') => feeOf((q) => { q.step.fills = [fill(1, '-100000000'), fill(0, '4000000', MARKS[0], btcRole)]; q.step.fee = fee; }, { params, vault });
  assert.deepEqual(await close('800000'), ['800000', '800000']);
  assert.deepEqual(await close('600000', 'maker'), ['600000', '600000']);
  for (const fee of ['600000', '1400000']) await assert.rejects(close(fee), mismatch);
  await assert.rejects(close('800000', 'maker'), mismatch);
  // A library that counts otherwise stops the trade even when the quote agrees with the wallet.
  await wallet({ deps: { wasm: { ...WASM, perpMinimumFee: () => '600001' } } }).refused('placePerpOrder', order, mismatch);
});

test('the fee of a large pair is exact past what a double holds, in either settlement precision', async () => {
  // 40000.00012345 ETH at 3000 USD is 12000000037035000 in 1e-8 USD, more than its 0.03 BTC hedge
  // rounded to a satoshi (12000000037000000). Two basis points of it, rounded down, in atoms.
  for (const [precision, scale, fee, wrong] of [[6, 100, '24000000074', '24000000075'], [8, 1, '2400000007407', '2400000007400']]) {
    const big = (n) => String(BigInt(n) * 100n / BigInt(scale));
    const vault = vaultOf({ trader: big('50000000000000') }, { liq_bond_atoms: big('100000000000000') });
    const params = { ...order, size: '4000000012345' };
    for (const [asked, ok] of [[fee, true], [wrong, false], [String(BigInt(fee) * 2n), false]]) {
      const w = wallet({ vault });
      w.policy = { ...w.policy, settlement_assets: [{ id: USDC, ticker: 'USDC', precision }] };
      w.tamper = patch((q) => { q.step.fee = asked; });
      if (!ok) { await w.refused('placePerpOrder', params, mismatch); continue; }
      assert.deepEqual(await w.ask('placePerpOrder', params), { filled: params.size, state_seq: '8' });
      const { step, state } = w.calls[0][1];
      assert.deepEqual([step.fills[1].delta, step.fee, state.fees], ['-120000000370', fee, fee]);
      assert.equal(rowsOf(w.shown[0])['Trading fee'], fee + ' atoms of ' + USDC);
    }
  }
});

test('a drifted pair closes only against the opening this wallet kept', async () => {
  // 1 ETH bought against 0.04 BTC sold, when one was worth 4000 USD. Now it is worth 3000.
  const opening = [fill(1, '100000000', '400000000000'), fill(0, '-4000000')];
  const positions = held([0, '-4000000'], [1, '100000000', '400000000000']);
  const close = { ...order, side: 'sell', price: '29000000000', reduce_only: true };
  const quote = patch((q) => { q.step.fills = [fill(1, '-100000000'), fill(0, '4000000')]; q.step.fee = '800000'; q.opening = opening; });
  const w = wallet({ vault: vaultOf({ positions }, { cross_openings: [opening] }) });
  w.tamper = quote;
  assert.deepEqual(await w.ask('placePerpOrder', close), { filled: '100000000', state_seq: '8' });
  assert.match(rowsOf(w.shown[0]).Warning, /closes both positions in full/);
  assert.deepEqual(w.calls[0][1].state.positions, []);
  const unknown = wallet({ vault: vaultOf({ positions }) });
  unknown.tamper = quote;
  await unknown.refused('placePerpOrder', close, failed);
  // An order that may also open is not measured against an older pair.
  const fresh = wallet({ vault: vaultOf({ positions }, { cross_openings: [opening] }) });
  fresh.tamper = quote;
  await reason(fresh, 'placePerpOrder', /perpVerifyCrossTransition refused/, { ...close, reduce_only: false });
});

test('a price without a verified quorum is never quoted', async () => {
  const cases = {
    'a forged root': (o) => { o.attestations[2].message.markets_root = key(99); },
    'a forged signature': (o) => { o.attestations[0].signature = '00'.repeat(64); },
    'a signer outside the committee': (o) => { const m = o.attestations[1].message; m.key = key(50); o.attestations[1].signature = sign(m.key, sha(m)); },
    'the same signer twice': (o) => { o.attestations[1] = o.attestations[0]; },
    'four signers': (o) => { o.attestations.pop(); },
    'a changed mark': (o) => { for (const p of o.proofs[1]) p.leaf.mark = '1'; },
    'another market in the slot': (o) => { for (const p of o.proofs[1]) p.leaf.market.base = key(60); },
    'no proof of a market': (o) => { o.proofs = []; },
  };
  for (const [why, spoil] of Object.entries(cases)) {
    for (const method of ['placePerpOrder', 'splicePerpAccount', 'pledgePerpBtc', 'exitPerpAccount']) {
      const w = wallet({ vault: vaultOf({ positions: held([0, '-3000000'], [1, '100000000']) }) });
      w.tamper = patch((q) => spoil(q.oracle));
      await assert.doesNotReject(w.refused(method), why + ': ' + method);
    }
  }
  for (const time of [TIME - 121, TIME + 121]) {
    const w = wallet();
    w.tamper = (q) => ({ ...q, oracle: oracle({ time }) });
    await w.refused('placePerpOrder');
  }
  const none = wallet();
  none.tamper = ({ oracle: _, ...q }) => q;
  await none.refused('placePerpOrder');
  // A quote cannot bring its own committee, and a fill rests on the verified funding.
  const own = wallet();
  own.tamper = patch((q) => { q.oracle.committee = [key(50)]; q.step.fills[0].funding = '5'; });
  await own.refused('placePerpOrder', order, failed);
});

test('an answer of a verifier that is not a clear yes refuses', async () => {
  const only = (name, answer, more) => wallet({ ...more, deps: { wasm: { ...WASM, [name]: answer } } });
  const thrown = async () => { throw new Error(PSET); };
  // These return nothing when they hold.
  for (const [name, method, params] of [['perpVerifyPortfolioSignatures', 'exitPerpAccount'], ['perpValidatePortfolio', 'splicePerpAccount'],
    ['perpVerifyCrossTransition', 'placePerpOrder'], ['perpVerifyTransition', 'placePerpOrder', usdOrder]]) {
    for (const answer of [thrown, () => false, () => null, () => 0, () => '', () => 'no', () => ({ ok: false })]) await only(name, answer).refused(method, params, failed);
  }
  // These answer in text.
  for (const [name, method] of [['perpVerifyMarket', 'placePerpOrder'], ['perpAdmit', 'placePerpOrder'], ['perpEvaluate', 'placePerpOrder'],
    ['perpMinimumFee', 'placePerpOrder'], ['perpPortfolioDigest', 'splicePerpAccount'], ['perpVaultSpendInfo', 'pledgePerpBtc'],
    ['perpRegisterPledge', 'pledgePerpBtc'], ['perpValidatePledge', 'pledgePerpBtc']]) {
    for (const answer of [thrown, () => false, () => true, () => undefined, () => '', () => '{', () => '{}', () => 'null']) await only(name, answer).refused(method);
  }
  const other = (name, change) => only(name, (...args) => JSON.stringify(change(J(WASM[name](...args)))));
  await reason(other('perpVerifyMarket', (m) => ({ ...m, market: { ...m.market, market_id: 2 } })), 'placePerpOrder', /another market/);
  await reason(other('perpRegisterPledge', (p) => ({ ...p, v_btc_sat: '999999' })), 'pledgePerpBtc', /another amount/);
  // A state admitted at a sequence that is not the next one, by verifiers that let it pass.
  for (const state_seq of ['7', '9', '6']) {
    const stale = wallet({ deps: { wasm: { ...WASM, perpVerifyCrossTransition: () => {}, perpAdmit: (...a) => JSON.stringify({ ...J(WASM.perpAdmit(...a)), state_seq }) } } });
    await reason(stale, 'placePerpOrder', /not the next state/);
    await stale.refused('placePerpOrder', order, mismatch);
  }
});

test('a trade past the margin, the price limit or the clock is refused', async () => {
  await wallet({ vault: vaultOf({ trader: '100000000' }) }).refused('placePerpOrder', order, failed);
  await wallet().refused('placePerpOrder', { ...order, price: '29999999999' }, mismatch);
  for (const late of [{ time: TIME + 121 }, { height: 1001 }, { time: TIME - 601 }, { height: 899 }, { time: 1.5 }, { height: -0 }, { time: undefined }]) {
    const w = wallet();
    w.tamper = (q) => ({ ...q, step: { ...q.step, ...late } });
    await w.refused('placePerpOrder');
  }
});

test('a declined approval signs nothing', async () => {
  for (const method of SIGNS) {
    const w = walletFor(method);
    w.during = () => false;
    await assert.rejects(w.ask(method), declined);
    assert.deepEqual([w.shown.length, w.calls], [1, []], method);
  }
});

test('an approval that comes too late signs nothing', async () => {
  for (const method of SIGNS) {
    const w = walletFor(method);
    w.during = () => { w.clock += QUOTE_MS; return true; };
    await assert.rejects(w.ask(method), unsigned);
    assert.deepEqual(w.calls, [], method);
  }
  const late = async (ms, { ttlMs, expires } = {}) => {
    const w = wallet({ ttlMs });
    w.tamper = (q) => ({ ...q, ...(expires ? { expires_at: TIME * 1000 + expires } : {}) });
    w.during = () => { w.clock += ms; return true; };
    await w.ask('placePerpOrder');
  };
  await late(QUOTE_MS - 1);
  await late(999, { ttlMs: 1000 });
  await assert.rejects(late(1000, { ttlMs: 1000 }), unsigned);
  await late(29_999, { expires: 30_000 });
  await assert.rejects(late(30_000, { expires: 30_000 }), unsigned);
  await assert.rejects(late(QUOTE_MS, { expires: 10 * QUOTE_MS }), unsigned, 'a quote cannot make an approval last longer');
  await assert.rejects(late(-1), unsigned, 'a clock set back');
  await assert.rejects(late(NaN), unsigned, 'a clock that says nothing');
  // Too late already when the approval would open, and an expiry nobody can read.
  for (const expires_at of [TIME * 1000, '1', null, 1.5]) {
    const w = wallet();
    w.tamper = (q) => ({ ...q, expires_at });
    await w.refused('placePerpOrder', order, mismatch);
  }
});

test('the same terms prepared again do not make the first approval last longer', async () => {
  const method = 'dexFillPayLock', w = wallet(), start = w.clock, held = [];
  // Both payloads as the provider builds them, caught on their way to confirm.
  const backend = { [method]: { prepare: w.hooks[method].prepare, confirm: async (p) => { held.push(p); throw new Error('held'); } } };
  const provider = createSeqdexProvider({ ...w.providerDeps, backend });
  for (const ms of [0, 140_000]) {
    w.clock = start + ms;
    await assert.rejects(provider.request(method, ASKS[method], w.site), failed);
  }
  const [first, second] = held;
  assert.deepEqual([first.params, first.review], [second.params, second.review], 'the same terms');
  assert.notEqual(first.commitment, second.commitment);
  assert.equal(QUOTE_MS, 150_000);
  w.clock = start + 160_000;
  await assert.rejects(w.hooks[method].confirm(first), { ...mismatch, message: 'the quote expired' });
  assert.deepEqual(w.calls, [], 'nothing was signed for the expired approval');
  assert.deepEqual(await w.hooks[method].confirm(second), { swapId: TXID, state: 'pending' });
  for (const used of [first, second]) await assert.rejects(w.hooks[method].confirm(used), { ...mismatch, message: 'no such quote' });
  assert.deepEqual(w.kinds(), ['commit']);
});

test('a wallet locked or changed during the approval signs nothing', async () => {
  for (const method of SIGNS) {
    for (const next of [null, undefined, '', 'wallet-1/unlock-2', 'wallet-2/unlock-1']) {
      for (const bare of [true, false]) {
        const w = walletFor(method, { bare });
        w.during = () => { w.session = next; return true; };
        // The provider asks the hooks' unlocked() and walletGen() first. On their own they refuse too.
        await assert.rejects(w.ask(method), bare || next ? unsigned : locked);
        assert.deepEqual(w.calls, [], method);
      }
    }
  }
  // While the venue was quoting, and while a silent read was under way.
  const w = wallet();
  w.tamper = (q) => { w.session = 'wallet-2'; return q; };
  await w.refused('placePerpOrder', order, mismatch);
  const r = wallet();
  r.deps.credits.balance = async () => { r.session = 'wallet-2'; return { available: '1', locked: '1' }; };
  await r.refused('getFeeCreditStatus', undefined, mismatch);
  // Locked from the start. A session that is a promise names nothing, even one kept and given again.
  const promise = Promise.resolve(null);
  for (const session of [null, undefined, false, true, '', NaN, {}, promise]) {
    const shut = wallet({ bare: true });
    shut.session = session;
    for (const method of METHODS) await shut.refused(method, undefined, mismatch);
    const told = wallet();
    told.session = session;
    for (const method of METHODS) await assert.rejects(told.ask(method), locked);
    assert.deepEqual([told.quotes, told.shown, told.calls], [0, [], []]);
  }
  const broken = wallet({ deps: { session: () => { throw new Error(PSET); } } });
  await broken.refused('exitPerpAccount', undefined, failed);
});

test('a wallet locked at the signature itself: nothing signed is said only when it is so', async () => {
  const deskOf = (method) => ({ dexFillPayLock: 'paylock', dexSwapConfidentialBtc: 'confidential' })[method] ?? 'perp';
  const stepOf = (method) => COSIGNED.includes(method) ? 'cosign' : 'commit';
  for (const method of SIGNS) {
    // At the guard, before the first signature.
    const w = walletFor(method);
    w.deps[deskOf(method)][stepOf(method)] = async ({ live }) => { w.session = null; live(); w.calls.push(['signed']); };
    await assert.rejects(w.ask(method), unsigned, method);
    assert.deepEqual(w.calls, [], method);
    // Signed although the guard said no, or without asking it: no success, and no promise either.
    for (const careless of [({ live }) => { try { live(); } catch {} }, () => {}]) {
      const c = walletFor(method), adapter = c.deps[deskOf(method)], signer = adapter[stepOf(method)];
      adapter[stepOf(method)] = async (ask) => { c.session = null; careless(ask); return signer({ ...ask, live: () => {} }); };
      await assert.rejects(c.ask(method), unsure, method);
      assert.ok(!c.kinds().includes('commit') || stepOf(method) === 'commit', method);
    }
  }
  // After it: a co-signed step is in force, so it is kept. A vault's transaction is not sent.
  const step = wallet();
  step.afterCosign = () => { step.session = null; };
  assert.deepEqual(await step.ask('placePerpOrder'), { filled: '100000000', state_seq: '8' });
  assert.deepEqual(step.kinds(), ['cosign', 'commit']);
  for (const method of ['openPerpAccount', 'splicePerpAccount']) {
    const w = walletFor(method), { commit } = w.deps.perp;
    // Its sender is not even reached.
    w.deps.perp.commit = (ask) => { w.calls.push(['reached']); return commit(ask); };
    w.afterCosign = () => { w.session = null; };
    await assert.rejects(w.ask(method), unsure);
    assert.deepEqual(w.kinds(), ['cosign']);
  }
});

test('a vault is never funded, and a step never kept, without both valid signatures', async () => {
  for (const method of COSIGNED) {
    for (const spoil of [(s) => ({ ...s, clearing: '00'.repeat(64) }), (s) => ({ trader: s.clearing, clearing: s.trader }), ({ trader }) => ({ trader }), () => null,
      (s) => ({ ...s, ok: false })]) {
      const w = walletFor(method), { cosign } = w.deps.perp;
      w.deps.perp.cosign = async (ask) => spoil(await cosign(ask));
      await assert.rejects(w.ask(method), failed);
      assert.deepEqual(w.kinds(), ['cosign'], method);
    }
  }
});

test('an operation is reported done only when the wallet says what it did', async () => {
  const answers = { placePerpOrder: [{ state_seq: '7' }, { state_seq: 8 }], dexFillPayLock: [{ swapId: TXID, state: 'lost' }, { swapId: 'x', state: 'pending' }],
    exitPerpAccount: [{ txid: 'x' }, { txid: TXID, error: PSET }, { txid: TXID, ok: false }] };
  for (const [method, bad] of Object.entries(answers)) {
    for (const answer of [undefined, null, {}, false, ...bad]) {
      const w = wallet();
      w.deps[method === 'dexFillPayLock' ? 'paylock' : 'perp'].commit = async ({ live }) => { live(); return answer; };
      await assert.rejects(w.ask(method), (e) => e.code === failed.code && /Check your wallet/.test(e.message) && !PRIVATE.test(e.message), method);
    }
  }
});

test('a new vault is for the key of this wallet, before the approval and after it', async () => {
  const quoted = async (spoil) => {
    const w = walletFor('openPerpAccount');
    w.tamper = patch((q) => { Object.assign(q, spoil); });
    await w.refused('openPerpAccount', undefined, mismatch);
  };
  // The venue's own key as the trader's, the wallet's as the venue's, and no key at all.
  for (const trader_key of [key(71), CLEARING, TRADER.slice(2), '', null]) await quoted({ trader_key });
  for (const clearing_key of [TRADER, 'x', CLEARING.slice(2), 'zz'.repeat(32), '', null]) await quoted({ clearing_key });
  await quoted({ trader_key: CLEARING, clearing_key: TRADER });
  const upper = key(0xab), same = walletFor('openPerpAccount');
  same.deps.perp.traderKey = async () => upper;
  same.tamper = patch((q) => { q.trader_key = upper; q.clearing_key = upper.toUpperCase(); });
  await same.refused('openPerpAccount', undefined, mismatch);

  // The key is asked for this site, once before the approval and once after it.
  const w = walletFor('openPerpAccount'), asked = [];
  w.deps.perp.traderKey = async (ask) => { asked.push([ask, w.shown.length]); return TRADER; };
  assert.deepEqual(await w.ask('openPerpAccount'), { txid: TXID });
  assert.deepEqual(asked, [[{ origin: SITE }, 0], [{ origin: SITE }, 1]]);
  for (const own of [key(71), CLEARING, 'x', '', null, undefined]) {
    const before = walletFor('openPerpAccount');
    before.deps.perp.traderKey = async () => own;
    await before.refused('openPerpAccount', undefined, mismatch);
    const after = walletFor('openPerpAccount');
    after.during = () => { after.deps.perp.traderKey = async () => own; return true; };
    await assert.rejects(after.ask('openPerpAccount'), unsigned);
    assert.deepEqual([after.shown.length, after.calls], [1, []]);
  }
  // Without the adapter no perpetuals method is offered, the silent read included.
  const none = wallet({ deps: { perp: { ...w.deps.perp, traderKey: undefined } } });
  assert.ok(!none.provider.features.some((f) => /^perp/.test(f)));
  for (const method of PERPS) await none.refused(method, undefined, unavailable);
});

test('what is unavailable says so, before the approval and after it', async () => {
  const gone = async () => { throw coded('SEQDEX_UNAVAILABLE'); };
  const plain = { code: 'SEQDEX_UNAVAILABLE', message: 'This operation is unavailable in this wallet.' };
  const swap = (desk) => [[desk, 'verify'], ['credits', 'assetOf']], vault = [['perp', 'policy'], ['perp', 'vault'], ['perp', 'verifyTransaction']];
  const adapters = { dexFillPayLock: swap('paylock'), dexSwapConfidentialBtc: swap('confidential'), openPerpAccount: [...vault, ['perp', 'traderKey']],
    placePerpOrder: [...vault.slice(0, 2), ['wasm', 'perpAdmit']], splicePerpAccount: vault, pledgePerpBtc: vault, exitPerpAccount: vault };
  for (const method of SIGNS) {
    for (const [group, name] of adapters[method]) {
      const before = walletFor(method, { deps: { wasm: { ...WASM } } });
      before.deps[group][name] = gone;
      await before.refused(method, undefined, unavailable);
      const after = walletFor(method, { deps: { wasm: { ...WASM } } });
      after.during = () => { after.deps[group][name] = gone; return true; };
      await assert.rejects(after.ask(method), plain, method + ' ' + name);
      assert.deepEqual([after.shown.length, after.calls], [1, []], method + ' ' + name);
      // Any other failure there is still a refusal that signed nothing.
      const broken = walletFor(method, { deps: { wasm: { ...WASM } } });
      broken.during = () => { broken.deps[group][name] = async () => { throw coded('SEQDEX_OTHER'); }; return true; };
      await assert.rejects(broken.ask(method), unsigned, method + ' ' + name);
      assert.deepEqual(broken.calls, []);
    }
    // The signer: unavailable while it has not signed. Once it was let through, nobody can tell.
    const desk = { dexFillPayLock: 'paylock', dexSwapConfidentialBtc: 'confidential' }[method] ?? 'perp', step = COSIGNED.includes(method) ? 'cosign' : 'commit';
    const early = walletFor(method);
    early.deps[desk][step] = gone;
    await assert.rejects(early.ask(method), plain, method);
    const late = walletFor(method);
    late.deps[desk][step] = async ({ live }) => { live(); return gone(); };
    await assert.rejects(late.ask(method), unsure, method);
    if (step === 'cosign') {
      const half = walletFor(method);
      half.deps.perp.commit = gone;
      await assert.rejects(half.ask(method), unsure, method);
    }
  }
  // The hook itself, without the provider's own messages in between.
  const w = wallet(), intent = { origin: SITE, method: 'placePerpOrder', params: order };
  w.during = async () => false;
  let payload;
  const catcher = { placePerpOrder: { prepare: w.hooks.placePerpOrder.prepare, confirm: async (p) => { payload = p; return {}; } } };
  await assert.rejects(createSeqdexProvider({ ...w.providerDeps, backend: catcher, approver: { ask: async () => true } }).request(intent.method, order, w.site));
  w.deps.perp.policy = gone;
  await assert.rejects(w.hooks.placePerpOrder.confirm(payload), unavailable);
  await assert.rejects(w.hooks.placePerpOrder.confirm(payload), mismatch, 'the quote was used up all the same');
});

test('two approvals on one state: the second is checked against what the first left', async () => {
  const both = async (w, asks) => {
    let open = 0, go;
    const all = new Promise((r) => { go = r; });
    w.during = async () => { if (++open === asks.length) go(); await all; return true; };
    return settled(asks.map((a) => w.ask(...a)));
  };
  // Both were quoted at state 7. Two different states 8 would leave the venue to pick one.
  const w = wallet();
  const { cosign } = w.deps.perp;
  w.deps.perp.cosign = async (ask) => { const s = await cosign(ask); await new Promise((r) => setTimeout(r, 5)); return s; };
  assert.deepEqual((await both(w, [['placePerpOrder', order], ['placePerpOrder', usdOrder]])).sort(), ['SEQDEX_MISMATCH', 'done']);
  assert.deepEqual(w.kinds(), ['cosign', 'commit']);
  assert.equal(w.vault.state.state_seq, '8');
  // The same quote asked for twice is one quote.
  const t = wallet();
  assert.deepEqual((await both(t, [['exitPerpAccount'], ['exitPerpAccount']])).sort(), ['SEQDEX_MISMATCH', 'done']);
  assert.deepEqual(t.kinds(), ['commit']);
  // No two signers are ever at work together, whatever the methods.
  const m = wallet();
  let now = 0, most = 0;
  for (const [desk, name] of [['perp', 'cosign'], ['perp', 'commit'], ['paylock', 'commit'], ['confidential', 'commit']]) {
    const run = m.deps[desk][name];
    m.deps[desk][name] = async (ask) => {
      most = Math.max(most, ++now);
      await new Promise((r) => setTimeout(r, 3));
      try { return await run(ask); } finally { now--; }
    };
  }
  assert.deepEqual(await both(m, [['dexFillPayLock'], ['dexSwapConfidentialBtc'], ['pledgePerpBtc'], ['placePerpOrder']]), ['done', 'done', 'done', 'done']);
  assert.equal(most, 1);
  // One that failed does not stop the next, and one that waited too long is refused.
  const f = wallet();
  f.deps.paylock.commit = async ({ live }) => { live(); f.clock += QUOTE_MS; throw new Error(PSET); };
  assert.deepEqual(await both(f, [['dexFillPayLock'], ['dexSwapConfidentialBtc']]), ['SEQDEX_FAILED', 'SEQDEX_MISMATCH']);
  f.during = () => true;
  assert.deepEqual(await f.ask('dexSwapConfidentialBtc'), { swapId: TXID, state: 'pending' });
});

test('what the site asks is read once, as plain data', async () => {
  let reads = 0;
  const params = { ...order, get size() { return reads++ ? '900000000' : order.size; } };
  const plan = await wallet().hooks.placePerpOrder.prepare({ origin: SITE, method: 'placePerpOrder', params });
  assert.deepEqual([plan.params.size, plan.review.fills[0].delta, reads], ['100000000', '100000000', 1]);
  const { prepare } = walletFor('openPerpAccount').hooks.openPerpAccount;
  for (const bad of [new (class { asset = USDC; amount = '5'; })(), new Map(), new Date(), [], null, 'text', { asset: USDC, amount: () => '5' }, { asset: USDC, amount: 5n },
    { asset: USDC, amount: '-5' }, { asset: USDC, amount: '05' }, { asset: USDC.slice(1), amount: '5' }, { asset: USDC.slice(2) + 'zz', amount: '5' }, { asset: USDC, amount: '5', x: 1 },
    Object.create({ asset: USDC, amount: '5' })]) {
    await assert.rejects(prepare({ origin: SITE, method: 'openPerpAccount', params: bad }));
  }
  const place = (ask) => wallet().hooks.placePerpOrder.prepare(ask);
  await assert.rejects(place({ origin: SITE, method: 'openPerpAccount', params: order }), /not a request for this hook/);
  for (const origin of [undefined, '', null, 5]) await assert.rejects(place({ origin, method: 'placePerpOrder', params: order }));
  // normalize() lets -0 through as a market. It is not one.
  await wallet().refused('placePerpOrder', { ...usdOrder, market_id: -0 }, mismatch);
});

test('a quote is read once too: a getter cannot show one fee and sign another', async () => {
  let reads = 0;
  const w = wallet();
  w.tamper = (q) => ({ ...q, step: { ...q.step, get fee() { return reads++ ? '4000000000' : '600000'; } } });
  await w.ask('placePerpOrder');
  assert.deepEqual([reads, w.calls[0][1].step.fee], [1, '600000']);
  // Changing it later changes nothing either, and what is signed is frozen.
  const x = wallet();
  let quote;
  x.tamper = (q) => { quote = q; return q; };
  x.during = () => { quote.step.fee = '4000000000'; quote.step.fills[0].delta = '1'; return true; };
  await x.ask('placePerpOrder');
  const { step } = x.calls[0][1];
  assert.deepEqual([step.fee, step.fills[0].delta], ['600000', '100000000']);
  assert.throws(() => { step.fee = '1'; }, TypeError);
  // Plain JSON data only, wherever in the quote it is.
  for (const memo of [-0, 0.5, NaN, 5n, undefined, () => '', new Date(), new Map(), new (class { a = 1; })(), JSON.parse('{"__proto__":{}}')]) {
    const odd = wallet();
    odd.tamper = (q) => ({ ...q, transaction: { ...q.transaction, memo } });
    await reason(odd, 'exitPerpAccount', /expected (plain data|a plain object|whole numbers)/);
  }
  for (const [length, why] of [[4096, null], [4097, /too many entries/]]) {
    const long = wallet();
    long.tamper = (q) => ({ ...q, transaction: { ...q.transaction, memo: Array(length).fill(0) } });
    if (why) await reason(long, 'exitPerpAccount', why); else await long.ask('exitPerpAccount');
  }
  for (const no of [{ ok: false }, { error: PSET }]) {
    const refusing = wallet();
    refusing.tamper = (q) => ({ ...q, ...no });
    for (const method of ['placePerpOrder', 'dexFillPayLock']) await refusing.refused(method, undefined, failed);
  }
});

test('a vault or a transaction that changed during the approval signs nothing', async () => {
  for (const next of [vaultOf({ state_seq: '8' }), vaultOf({ state_seq: '6' }), vaultOf({}, { epoch: '4' }), { ...vaultOf(), state: { ...STATE, state_seq: '8' } }, null, undefined]) {
    for (const method of ['placePerpOrder', 'splicePerpAccount', 'pledgePerpBtc', 'exitPerpAccount']) {
      const w = wallet();
      w.during = () => { w.vault = next; return true; };
      await assert.rejects(w.ask(method), unsigned, method);
      assert.deepEqual(w.calls, [], method);
    }
  }
  const made = walletFor('openPerpAccount');
  made.during = () => { made.vault = vaultOf(); return true; };
  await assert.rejects(made.ask('openPerpAccount'), unsigned);
  // Locked while the operation was being checked again.
  const slow = wallet();
  slow.during = () => { slow.deps.perp.vault = async () => { slow.session = null; return slow.vault; }; return true; };
  await assert.rejects(slow.ask('exitPerpAccount'), unsigned);
  for (const method of ['dexFillPayLock', 'dexSwapConfidentialBtc']) {
    const swap = wallet();
    swap.during = () => { swap.facts = (f) => ({ ...f, btc_fee_sats: '121' }); return true; };
    await assert.rejects(swap.ask(method), unsigned);
    assert.deepEqual(swap.calls, []);
  }
  assert.deepEqual([made.calls, slow.calls], [[], []]);
});

test('an approval is for one quote, one display, one site, one method and one use', async () => {
  for (const method of SIGNS) {
    const intent = { origin: SITE, method, params: ASKS[method] };
    const fresh = async () => {
      // The payload as the provider builds it, caught on its way to confirm.
      const w = walletFor(method);
      let payload;
      const backend = { [method]: { prepare: w.hooks[method].prepare, confirm: async (p) => { payload = p; throw new Error('held'); } } };
      await assert.rejects(createSeqdexProvider({ ...w.providerDeps, backend }).request(method, intent.params, w.site), failed);
      assert.deepEqual(Object.keys(payload), ['origin', 'method', 'params', 'review', 'commitment', 'digest']);
      return [w, payload];
    };
    const other = METHODS.find((m) => m !== method && SIGNS.includes(m));
    for (const change of [{ origin: SITE + '.evil' }, { params: { ...intent.params, extra: '1' } }, { commitment: key(2) }, { commitment: undefined }, { digest: undefined }, { digest: 'x' },
      { digest: key(1) }, { method: other }, { review: null }]) {
      const [w, payload] = await fresh();
      await assert.rejects(w.hooks[method].confirm({ ...payload, ...change }), mismatch);
      assert.deepEqual(w.calls, [], method + ' ' + JSON.stringify(change));
    }
    const [r, seen] = await fresh();
    const review = { ...seen.review, fee: { ...seen.review.fee, atoms: '1' } };
    await assert.rejects(r.hooks[method].confirm({ ...seen, review }), mismatch);
    await assert.rejects(r.hooks[method].confirm(seen), mismatch, 'a refused attempt used it up');
    const [x, moved] = await fresh();
    await assert.rejects(x.hooks[other].confirm({ ...moved, method: other }), mismatch);
    const [w, payload] = await fresh();
    assert.deepEqual(await settled([w.hooks[method].confirm(payload), w.hooks[method].confirm(payload)]), ['done', 'SEQDEX_MISMATCH']);
    await assert.rejects(w.hooks[method].confirm(payload), mismatch);
    assert.equal(w.kinds().filter((k) => k === 'commit').length, 1, method);
    for (const bad of [null, undefined, 'x', 5n]) await assert.rejects(w.hooks[method].confirm(bad), mismatch);
  }
});

test('the vault moves: what each approval says is what the verified state will be', async () => {
  const open = walletFor('openPerpAccount');
  await open.ask('openPerpAccount');
  let [, op] = open.calls[0];
  assert.deepEqual([op.kind, op.origin, op.epoch, op.state.state_seq, op.state.trader, op.trader_key], ['open', SITE, '0', '0', '5000000000', TRADER]);
  assert.equal(rowsOf(open.shown[0])['Available margin after'], '5000 USD');

  // Fees past the flush leave the vault, the rest stays as the next floor.
  for (const [fees, left] of [['1440', '1440'], ['1441', '0']]) {
    const w = wallet({ vault: vaultOf({ fees, positions: held([1, '100000000']) }) });
    await w.ask('splicePerpAccount');
    op = w.calls[0][1];
    assert.deepEqual([op.kind, op.epoch, op.state.state_seq, op.state.trader, op.state.fees], ['withdraw', '4', '0', '4000000000', left]);
    assert.deepEqual(op.state.positions, held([1, '100000000']));
    assert.equal(rowsOf(w.shown[0])['Available margin after'], '3880 USD');
  }
  const deposit = wallet();
  await deposit.ask('splicePerpAccount', { ...ASKS.splicePerpAccount, direction: 'deposit' });
  assert.equal(deposit.calls[0][1].state.trader, '6000000000');

  const pledge = wallet();
  await pledge.ask('pledgePerpBtc');
  // 1000 USD of bitcoin: 900 of margin, less the release bond of 100.
  let rows = rowsOf(pledge.shown[0]);
  assert.equal(rows['Available margin after'], '5800 USD');
  assert.equal(rows.Value, '1000 USD at 100000 USD per BTC');
  assert.equal(rows['Bitcoin network fee'], '0.0000014 BTC (140 sats)');
  assert.equal(pledge.calls[0][1].pledge.v_btc_sat, '1000000');

  const exit = wallet({ vault: vaultOf({ positions: held([0, '-3000000'], [1, '100000000']) }) });
  await exit.ask('exitPerpAccount');
  rows = rowsOf(exit.shown[0]);
  assert.equal(rows['Open positions'], '6000 USD gross notional');
  assert.equal(rows['Available margin now'], '4805 USD');
  assert.deepEqual(exit.calls[0][1].signatures, exit.vault.signatures);
});

test('a vault move the wallet cannot verify is refused before the approval', async () => {
  const bad = async (method, { params, vault, tamper, code } = {}) => {
    const w = walletFor(method, vault === undefined ? {} : { vault });
    if (tamper) w.tamper = patch(tamper);
    await w.refused(method, params, code);
  };
  const move = ASKS.splicePerpAccount;
  await bad('splicePerpAccount', { params: { ...move, amount: '5000000001' }, code: mismatch });
  await bad('splicePerpAccount', { params: { ...move, amount: '4900000000' }, vault: vaultOf({ positions: held([1, '100000000']) }), code: mismatch });
  await bad('splicePerpAccount', { params: { ...move, asset: GOLD }, code: mismatch });
  await bad('openPerpAccount', { params: { asset: CREDIT, amount: '5' }, code: mismatch });
  for (const method of ['openPerpAccount', 'splicePerpAccount']) {
    await bad(method, { tamper: (q) => { q.height = 1001; }, code: mismatch });
    await bad(method, { tamper: (q) => { q.time = TIME + 121; }, code: mismatch });
  }
  for (const method of ['openPerpAccount', 'splicePerpAccount', 'pledgePerpBtc', 'exitPerpAccount']) {
    await bad(method, { tamper: (q) => { q.transaction.kind = method === 'exitPerpAccount' ? 'openPerpAccount' : 'exitPerpAccount'; }, code: failed });
    for (const fee of [{ asset: USDC, atoms: '-1' }, { asset: USDC, atoms: '1.5' }, { asset: USDC, atoms: 200 }, { asset: 'BTC', atoms: '1' }, { asset: USDC, atoms: '1', x: '1' }, null]) {
      await bad(method, { tamper: (q) => { q.transaction.fee = fee; }, code: mismatch });
    }
  }
  for (const spoil of [{ vault_id: key(70) }, { trader: key(71) }, { clearing: key(72) }, { oracles: [...COMMITTEE].reverse() }]) {
    await bad('pledgePerpBtc', { tamper: (q) => { Object.assign(q.btc_vault, spoil); }, code: mismatch });
  }
  await bad('pledgePerpBtc', { tamper: (q) => { q.btc_vault.h_btc_longstop = 5609; }, code: failed });
  await bad('pledgePerpBtc', { tamper: (q) => { q.h_fund = 1001; }, code: mismatch });
  await bad('pledgePerpBtc', { vault: vaultOf({ trader: '99999999' }), code: mismatch });
  // The wallet's own record has to carry both signatures, and say all it is asked.
  const missing = ({ btc_credit_active, aux, cross_openings, ...v }, more) => ({ ...v, btc_credit_active, aux, cross_openings, ...more });
  for (const method of SIGNS.filter((m) => PERPS.includes(m) && m !== 'openPerpAccount')) {
    await bad(method, { vault: { ...vaultOf(), state: { ...STATE, trader: '9000000000', reserve: '1000000000' } }, code: failed });
    await bad(method, { vault: null, code: unavailable });
    for (const more of [{ btc_credit_active: 'yes' }, { btc_credit_active: true }, { aux: [{ market_id: 1 }] }, { cross_openings: null }]) {
      await bad(method, { vault: missing(vaultOf(), more), code: mismatch });
    }
  }
  await bad('openPerpAccount', { vault: vaultOf(), code: unavailable });
  await bad('exitPerpAccount', { vault: { ...vaultOf(), settle_total: '1' }, code: failed });
  await bad('splicePerpAccount', { tamper: (q) => { q.time = STATE.state_time_s - 1; }, code: mismatch });
  await bad('splicePerpAccount', { tamper: (q) => { q.height = STATE.min_seq_height - 1; }, code: mismatch });
  await reason(wallet({ vault: vaultOf({ pledge: { v_btc_sat: '50000', b_rel_min_atoms: '1' }, release_bond: '1' }) }), 'pledgePerpBtc', /a pledge already/);
  const odd = wallet();
  odd.policy = { ...odd.policy, settlement_assets: [{ id: USDC, ticker: 'USDC', precision: 7 }] };
  await reason(odd, 'exitPerpAccount', /settlement precision/);
});

test('PayLock fills: interactive, from the lock, and out of a covenant', async () => {
  const w = wallet();
  assert.deepEqual(await w.ask('dexFillPayLock'), { swapId: TXID, state: 'pending' });
  assert.equal(rowsOf(w.shown[0])['You receive'], '10000 atoms of ' + GOLD);
  assert.equal(rowsOf(w.shown[0])['Settlement fee'], '1000 BtcFeeCredit atoms from escrow are burned on claim');
  await w.ask('dexFillPayLock', { ...spot, paylock: { ...paylock, feeMode: 'SEQ_DRIP' } });
  assert.match(rowsOf(w.shown[1])['Settlement fee'], /^2 atoms.*to stakers$/);
  await w.ask('dexFillPayLock', { ...spot, paylock_covenant: covenant });
  assert.equal(rowsOf(w.shown[2])['Reservation bond'], '10 atoms of ' + GOLD);
  assert.equal(w.calls[0][1].facts.price_sat, '1000');
  w.deps.paylock.commit = async ({ live }) => { live(); return { swapId: TXID.toUpperCase().replace(/^34/, 'AB'), state: 'settled' }; };
  assert.deepEqual(await w.ask('dexFillPayLock'), { swapId: 'ab' + TXID.slice(2), state: 'settled' });
});

test('a swap whose transactions say something else is refused before the approval', async () => {
  const bad = async (method, facts, params = ASKS[method]) => {
    const w = wallet();
    w.facts = (f) => ({ ...f, ...facts });
    await w.refused(method, params);
  };
  for (const method of ['dexFillPayLock', 'dexSwapConfidentialBtc']) {
    const secret = method === 'dexSwapConfidentialBtc';
    for (const facts of [
      { atoms: '9999' }, { atoms: 10000 }, { price_sat: '1001' }, { base: USDC }, { base: 'x' }, { side: secret ? 'buy' : 'sell' }, { fee_mode: 'SEQ_DRIP' },
      { confidential: !secret }, { credit: { asset: CREDIT, atoms: '999' } }, { credit: { asset: USDC, atoms: '1000' } }, { credit: undefined }, { credit: null },
      { deadline: 1002 }, { fee: null }, { btc_fee_sats: '-1' }, { covenant: { price_num: '1' } }, { ok: false },
    ]) await bad(method, facts);
    for (const answer of [async () => { throw new Error('bad proof ' + PSET); }, async () => null]) {
      const w = wallet();
      w.deps[secret ? 'confidential' : 'paylock'].verify = answer;
      await w.refused(method, ASKS[method], failed);
    }
  }
  for (const supervised of [true, undefined, null]) await bad('dexSwapConfidentialBtc', { supervised });
  await bad('dexFillPayLock', { drip_atoms: '-1' }, { ...spot, paylock: { ...paylock, feeMode: 'SEQ_DRIP' } });
  const terms = { price_num: '1', price_den: '10', min_lot: '6000', bond: covenant.bond };
  for (const c of [{ price_num: '2' }, { price_den: '9' }, { min_lot: '5999' }, { bond: { asset: GOLD, atoms: '11' } }, { bond: { asset: USDC, atoms: '10' } }]) {
    await bad('dexFillPayLock', { covenant: { ...terms, ...c } }, { ...spot, paylock_covenant: covenant });
  }
  await bad('dexFillPayLock', { covenant: null }, { ...spot, paylock_covenant: covenant });
  // The credit itself cannot be what is swapped.
  await wallet().refused('dexFillPayLock', { ...spot, base: CREDIT, paylock }, mismatch);
});

test('a confidential swap shows the unblinded amounts and keeps the openings', async () => {
  const w = wallet();
  assert.deepEqual(await w.ask('dexSwapConfidentialBtc'), { swapId: TXID, state: 'pending' });
  const rows = rowsOf(w.shown[0]);
  assert.equal(rows['You send'], '10000 atoms of ' + GOLD);
  assert.equal(rows['You receive'], '0.00001 BTC (1000 sats)');
  assert.match(rowsOf(w.shown[0]).Warning, /Only the Sequentia leg is confidential/);
  assert.equal(w.calls[0][1].facts.unblinded, BLINDING, 'the wallet still has them');
  assert.doesNotMatch(JSON.stringify(w.shown), PRIVATE);
});

test('fee credits: the balances alone, of the credit the wallet derives', async () => {
  const w = wallet();
  assert.deepEqual(await w.ask('getFeeCreditStatus', { asset: GOLD.toUpperCase() }), { asset: GOLD, creditAsset: CREDIT, availableAtoms: '2500', lockedAtoms: '1000' });
  for (const balance of [{ available: '-1', locked: '0' }, { available: 1, locked: '0' }, { available: '1' }, null, { available: '1', locked: '1', ok: false }]) {
    w.deps.credits.balance = async () => balance;
    await w.refused('getFeeCreditStatus', undefined, failed);
  }
  await assert.rejects(w.hooks.getFeeCreditStatus({ origin: SITE, method: 'getPerpAccount', params: { asset: 'BTC' } }), /not a request for this hook/);
  w.deps.credits.assetOf = async () => 'BTC';
  await w.refused('getFeeCreditStatus', undefined, failed);
});

test('the account: what was co-signed, in SeqDEX units, or an empty one to open', async () => {
  const pledge = { v_btc_sat: '1000000', b_rel_min_atoms: '100000000' };
  const aux = [{ market_id: 1, decimals: 8, init_weight_bps: 8000, maint_weight_bps: 9000 }];
  const state = { pledge, release_bond: '100000000', realized_pnl_usd: '-5', aux: [{ balance: '200', price: MARKS[1] }], positions: held([0, '-3000000']) };
  const w = wallet({ vault: vaultOf(state, { btc_credit_active: true, settle_asset: GOLD, aux }) });
  assert.deepEqual(await w.ask('getPerpAccount'), {
    settle: { ticker: 'USDC', decimals: 6, balance: '5000000000' },   // bridged USDC counts as USDC
    realized_pnl_usd: '-5', btc_pledge: { sats: '1000000', credit_active: true },
    collateral: [{ market_id: 1, balance: '200', init_bps: 8000, maint_bps: 9000 }],
    positions: [{ market_id: 0, size: '-3000000', entry_price: MARKS[0], entry_funding: '0' }],
  });
  w.vault = null;
  assert.deepEqual(await w.ask('getPerpAccount'), { settle: { ticker: 'USDC', decimals: 6, balance: '0' }, realized_pnl_usd: '0', btc_pledge: null, collateral: [], positions: [] });
  w.policy = { ...w.policy, settlement_assets: [] };
  await w.refused('getPerpAccount', undefined, unavailable);
  await wallet({ vault: { ...vaultOf(), state: { ...STATE, realized_pnl_usd: '5' } } }).refused('getPerpAccount', undefined, failed);
  // accountResult() reads a pledge that is not there as none. A record that does not say is refused.
  const { pledge: _, ...silent } = STATE, v = vaultOf();
  const digest = digestOf(silent, GENESIS, VAULT, '3');
  const unsaid = { ...v, state: silent, signatures: { trader: sign(TRADER, digest), clearing: sign(CLEARING, digest) } };
  await wallet({ vault: unsaid }).refused('getPerpAccount', undefined, mismatch);
});
