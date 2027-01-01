// The wallet's side of the SeqDEX methods: the `seqdex` object of makeStack, which is the `backend`
// of createSeqdexProvider (seqdex-provider.mjs). A hook believes nobody: what a venue or a seller
// quotes is checked by SWK's verifiers and against the wallet's own vault before the terminal shows
// its one approval, and all of it again once the person approved.
// No network and no keys here: everything comes through `deps`.
//
// deps:
//   session()   a string or a whole number naming the open wallet and this unlock of it, null while
//               locked. It must change when the wallet is locked or another one opens.
//   meta        asset names and precisions as the approval shows them: assetMeta() of stack.mjs over
//               the registry and the node that makeStack is given. The approval digest covers these
//               words, so a different answer here refuses the approval. Without it nothing signs.
//   now()       milliseconds; optional
//   ttlMs       how long a quote may wait for its approval; optional. The quote's own `expires_at`
//               (milliseconds) can only shorten it.
//   wasm        SWK's perpetuals verifiers under their own names (lwk_wasm/src/perp.rs)
//   perp        the perpetuals of this wallet:
//     policy()  what the wallet itself knows of the protocol, authenticated by it:
//               { genesis, height, committee: [7 keys], settlement_assets: [{ id, ticker, precision }],
//                 markets: [{ market_id, base, quote, decimals, imr_bps, mmr_bps, liq_pen_bps }] }
//               `height` is Sequentia's tip. Asset ids are as displayed, all other hex in wire order.
//     vault({ origin })  the site's vault out of the wallet's records, or null when it has none:
//               { vault_id, epoch, settle_asset, settle_total, fee_floor, liq_bond_atoms, aux,
//                 btc_credit_active, trader_key, clearing_key, signatures: { trader, clearing },
//                 state, cross_openings: [[fill, btcFill]] }
//               `state` and `aux` are SWK's Portfolio and [AuxRisk]; `cross_openings` are the pairs
//               this wallet opened and has not closed.
//     traderKey({ origin })  the wallet's own key for a new vault of this site, x-only hex
//     quote({ method, params, vault })  the venue's offer, never trusted (see each builder below).
//               `oracle: { attestations: [5], proofs: [[5 of one market], ...] }` prices it.
//     verifyTransaction(operation)  reads operation.transaction and throws unless it does what the
//               operation says and nothing else. Answers { fee: { asset, atoms } } and, for a
//               pledge, btc_fee_sats and fund_height, all from the transaction and the chain.
//     cosign({ operation, live })  both signatures of operation.digest: { trader, clearing }
//     commit({ operation, signatures, live })  keeps the co-signed state. Answers { state_seq } of
//               the state kept for a step. Any other operation has a transaction, which it signs
//               and sends: { txid }
//   paylock, confidential   the two kinds of swap, each:
//     quote({ method, params })    the seller's terms and transactions, never trusted
//     verify({ method, params, quote })  SWK's verifier over them, which unblinds what is blinded.
//               Throws, or answers what they really say: { side, base, atoms, price_sat, fee_mode,
//               confidential, floor, deadline, btc_fee_sats, fee: { asset, atoms } } with
//               credit: { asset, atoms } for PREPAID_CREDIT, drip_atoms for SEQ_DRIP,
//               covenant: { price_num, price_den, min_lot, bond } for a covenant, and
//               supervised for a confidential swap.
//     commit({ operation, live })  { swapId, state }
//   credits     assetOf(asset) the fee credit of an asset id or 'BTC', derived by the wallet
//               balance(creditAsset) { available, locked } in atoms
//
// cosign and commit call live() right before each signature: it throws once the wallet was locked,
// another one opened or the quote expired. An answer given without having called it is refused,
// except the commit of a step, which signs nothing. A method whose deps are missing gets no hook, so
// the provider never advertises it. Every answer that is checked here is JSON data: an undefined
// field, `ok: false` or an `error` refuses it. An adapter that cannot serve for now throws an error
// with the code SEQDEX_UNAVAILABLE, which reaches the provider as it is unless a signature may have
// been made by then.
import { createHash, randomBytes } from 'node:crypto';
import { codedError, normalize, hex, approvalDisplay, accountResult, creditResult } from './seqdex-terms.mjs';

const VERIFIERS = ['perpVerifyPortfolioSignatures', 'perpValidatePortfolio', 'perpVerifyMarket', 'perpMinimumFee',
  'perpAdmit', 'perpVerifyTransition', 'perpVerifyCrossTransition', 'perpPortfolioDigest', 'perpEvaluate',
  'perpVaultSpendInfo', 'perpRegisterPledge', 'perpValidatePledge'];

// Shorter than the approval's own five minutes (approve.mjs): a quote rests on oracle prices.
export const QUOTE_MS = 150_000;
const ORACLE_AGE_S = 120;   // the oldest price a quote may rest on, and the spread SWK allows a quorum
const CLOCK_SKEW_S = 120;
const FEE_BPS = 2n;
const FLUSH_ATOMS = 1441n;  // fees from here up leave the vault at a splice (seqdex's perpmaker)
const SWAP_STATES = ['pending', 'settled'];

const mismatch = (why) => codedError('SEQDEX_MISMATCH', why);
const failed = (why) => codedError('SEQDEX_FAILED', why);
const unavailable = (why) => codedError('SEQDEX_UNAVAILABLE', why);
const isUnavailable = (e) => e?.code === 'SEQDEX_UNAVAILABLE';
function need(ok, why) { if (!ok) throw mismatch(why); }
// An id out of a quote or a record. hex() alone would blame the site's request for it.
function id32(v, name) {
  try { return hex(v, name); } catch { throw mismatch(name + ' must be 64 hex characters'); }
}

// Plain data, every field read once, frozen: nothing a getter or a later write could change
// between a check and a signature. Anything else is refused, -0 and class instances included.
function snapshot(v, depth = 0) {
  if (v === null || typeof v === 'string' || typeof v === 'boolean') return v;
  if (typeof v === 'number') {
    need(Number.isSafeInteger(v) && !Object.is(v, -0), 'expected whole numbers');
    return v;
  }
  need(typeof v === 'object' && depth < 16, 'expected plain data');
  if (Array.isArray(v)) {
    const { length } = v;
    need(length <= 4096, 'too many entries');
    return Object.freeze(Array.from({ length }, (_, i) => snapshot(v[i], depth + 1)));
  }
  const proto = Object.getPrototypeOf(v);
  need(proto === Object.prototype || proto === null, 'expected a plain object');
  const out = {};
  for (const k of Object.keys(v)) {
    need(k !== '__proto__', 'expected plain data');
    out[k] = snapshot(v[k], depth + 1);
  }
  return Object.freeze(out);
}

// The engine's way of saying no without throwing.
function answered(v) {
  if (v && typeof v === 'object' && (v.ok === false || v.error)) throw failed('the wallet refused');
  return v;
}
const take = async (run) => answered(snapshot(await run()));

const text = (v) => JSON.stringify(v);
const same = (a, b) => text(a) === text(b);
const hash = (v) => createHash('sha256').update(text(v)).digest('hex');
function big(v) {
  need(typeof v === 'string' && /^(0|-?[1-9]\d{0,38})$/.test(v), 'expected a decimal integer string');
  return BigInt(v);
}
const abs = (n) => n < 0n ? -n : n;
function notional(quantity, price, decimals) {
  const unit = 10n ** BigInt(decimals);
  return (abs(big(quantity)) * big(price) + unit - 1n) / unit;
}

export function createSeqdexHooks(deps) {
  const { session, meta, now = () => Date.now(), ttlMs = QUOTE_MS, wasm, perp, paylock, confidential, credits } = deps;
  if (typeof session !== 'function') throw new TypeError('session is required');
  if (!Number.isSafeInteger(ttlMs) || ttlMs <= 0) throw new TypeError('ttlMs must be a positive whole number');
  const has = (o, names) => !!o && names.every((k) => typeof o[k] === 'function');
  const pending = new Map();   // commitment -> what was quoted, until it is used or expires

  // A promise is never equal to what it resolves to, so it cannot name an unlock.
  const isSession = (s) => (typeof s === 'string' && s !== '') || Number.isSafeInteger(s);
  function signedIn() {
    const s = session();
    need(isSession(s), 'the wallet is locked');
    return s;
  }

  // Several approvals may be waiting at once, and two of them may rest on one state. Confirmed one at
  // a time, the second is checked against what the first left, never beside it.
  let turn = Promise.resolve();
  function inTurn(run) {
    const out = turn.then(run);
    turn = out.then(() => {}, () => {});
    return out;
  }

  // ---- SWK's verifiers: a throw, a false or an unreadable answer all refuse ----
  async function call(name, args) {
    try { return await wasm[name](...args.map((a) => typeof a === 'string' ? a : text(a))); }
    catch (e) { throw isUnavailable(e) ? e : failed(name + ' refused'); }
  }
  async function readText(name, ...args) {
    const out = await call(name, args);
    if (typeof out !== 'string' || !out) throw failed(name + ' gave no answer');
    return out;
  }
  const readJson = async (name, ...args) => snapshot(JSON.parse(await readText(name, ...args)));
  // These throw or return nothing. Anything but that or a plain yes is no answer to rely on.
  async function verify(name, ...args) {
    const out = await call(name, args);
    if (out !== undefined && out !== true) throw failed(name + ' refused');
  }

  // ---- the vault and the prices ----
  async function readPolicy() {
    const p = await take(() => perp.policy());
    const settlement = p.settlement_assets.map(({ id, ticker, precision }) => {
      need(precision === 6 || precision === 8, 'unknown settlement precision');
      // SeqDEX settles bridged USDC as USDC.
      return { id: id32(id, 'settlement asset'), ticker: ticker.replace(/\.e$/, ''), precision, scale: String(10n ** BigInt(8 - precision)) };
    });
    return { ...p, settlement };
  }
  function settlementOf(policy, id) {
    const asset = policy.settlement.find((a) => a.id === id);
    need(asset, 'not a settlement asset of this wallet');
    return asset;
  }
  const verifySignatures = (state, genesis, vaultId, epoch, keys, signatures) => verify('perpVerifyPortfolioSignatures',
    state, genesis, vaultId, epoch, { key: keys.trader_key, signature: signatures.trader }, { key: keys.clearing_key, signature: signatures.clearing });
  async function readVault(origin, policy) {
    const v = await take(() => perp.vault({ origin }));
    if (v === null) return null;
    await verifySignatures(v.state, policy.genesis, v.vault_id, v.epoch, v, v.signatures);
    await verify('perpValidatePortfolio', v.state, v.settle_total, v.fee_floor);
    // What is not in the co-signed state. Missing, it would read as "none" further down.
    need(v.state.pledge === null || typeof v.state.pledge === 'object', 'unknown pledge');
    need(typeof v.btc_credit_active === 'boolean' && (v.state.pledge || !v.btc_credit_active), 'unknown pledge credit');
    need(Array.isArray(v.aux) && v.aux.length === v.state.aux.length, 'unknown collateral');
    need(Array.isArray(v.cross_openings), 'unknown open pairs');
    return { ...v, settle: settlementOf(policy, v.settle_asset) };
  }

  function marketOf(policy, id) {
    const m = policy.markets.find((x) => x.market_id === id);
    need(m, 'unknown market');
    return m;
  }
  // The quorum's median of every market a portfolio needs, in ascending order, with its rates. The
  // committee, the market's identity and the oldest time allowed are the wallet's, never the quote's.
  async function readMarks({ policy, at, quote }, state, aux, more = []) {
    const ids = [...new Set([...state.positions.map((p) => p.market_id), ...aux.map((a) => a.market_id), ...(state.pledge ? [0] : []), ...more])].sort((a, b) => a - b);
    if (!ids.length) return [];
    const { attestations, proofs } = quote.oracle;
    const seconds = Math.floor(at / 1000);
    need(attestations.every((a) => a.message.time <= seconds + CLOCK_SKEW_S), 'an oracle price from the future');
    const quorum = { committee: policy.committee, attestations, time_floor: seconds - ORACLE_AGE_S };
    const out = [];
    for (const id of ids) {
      const { market_id, base, quote: unit, decimals, imr_bps, mmr_bps, liq_pen_bps } = marketOf(policy, id);
      const identity = { market_id, base, quote: unit, decimals };
      const opened = proofs.find((set) => set[0].leaf.market.market_id === id);
      need(opened, 'no oracle proof for a market of this vault');
      const median = await readJson('perpVerifyMarket', quorum, identity, opened);
      need(median.market.market_id === id, 'the oracle answered for another market');
      out.push({ median, imr_bps, mmr_bps, liq_pen_bps });
    }
    return out;
  }
  const markOf = (marks, id) => marks.find((m) => m.median.market.market_id === id).median.mark;

  const totalOf = (s) => String([s.trader, s.reserve, s.fees, s.release_bond].reduce((sum, n) => sum + big(n), 0n));
  const riskOf = (v, state, marks, credit = v.btc_credit_active) => ({
    settle_scale: v.settle.scale, settle_total: totalOf(state), fee_floor: v.fee_floor, liq_bond_atoms: v.liq_bond_atoms,
    aux: v.aux, markets: marks, btc_credit_active: credit,
  });
  async function marginOf(risk, state) {
    const v = await readJson('perpEvaluate', risk, state, 'mark');
    return String(big(v.initial_equity) - big(v.im));
  }
  // A state nobody can use yet would leave the wallet without its exit until then.
  function checkClock({ policy, at }, time, height) {
    need(Number.isSafeInteger(time) && time <= Math.floor(at / 1000) + CLOCK_SKEW_S, 'the state is dated in the future');
    need(Number.isSafeInteger(height) && height <= policy.height, 'the state is for a later block');
  }

  // The first state of the next funding epoch, as the wallet counts it: only what `change` names
  // moves. Fees past the flush leave for the stakers, and what stays is the new floor.
  async function nextEpoch(ctx, marks, time, height, change) {
    const { vault: v } = ctx;
    checkClock(ctx, time, height);
    need(time >= v.state.state_time_s && height >= v.state.min_seq_height, 'the next epoch starts before this one');
    const fees = big(v.state.fees) >= FLUSH_ATOMS ? '0' : v.state.fees;
    const state = { ...v.state, state_seq: '0', state_time_s: time, min_seq_height: height, fees,
      aux: v.state.aux.map((a, i) => ({ balance: a.balance, price: markOf(marks, v.aux[i].market_id) })), ...change };
    await verify('perpValidatePortfolio', state, totalOf(state), fees);
    return { state, vault: { ...v, fee_floor: fees } };
  }

  async function withDigest(ctx, operation) {
    const { genesis } = ctx.policy;
    const digest = await readText('perpPortfolioDigest', operation.state, genesis, operation.vault_id, operation.epoch);
    return { ...operation, genesis, digest: id32(digest, 'state digest') };
  }
  const readTransaction = (operation) => take(() => perp.verifyTransaction(operation));
  const reviewOf = (vaultId, epoch, seq, fee, margin) => ({ vault_id: vaultId, funding_epoch: epoch, state_seq: seq, fee, margin_usd: margin });

  // ---- each operation: { review, operation }, built twice from one quote ----
  // A builder gets { origin, params, quote, at, policy, vault }. Only `quote` is the other side's.

  // quote: { step, oracle }, `step` being SWK's Step.
  async function buildOrder(ctx) {
    const { params: p, quote: { step }, vault: v, policy } = ctx;
    const cross = p.priced_in === 'BTC';
    const size = big(p.size) * (p.side === 'buy' ? 1n : -1n);
    need(step.fills.length === (cross ? 2 : 1), cross ? 'a BTC pair needs its market and its BTC hedge' : 'a USD market has one leg');
    const [base, hedge] = step.fills;
    need(base.market_id === p.market_id && big(base.delta) === size, 'the first leg is not the order');
    if (cross) {
      need(hedge.market_id === 0, 'the second leg of a BTC pair must be BTC-USD');
      need(big(hedge.delta) * size < 0n, 'the legs of a BTC pair must be on opposite sides');
    }
    for (const f of step.fills) {
      need(f.decimals === marketOf(policy, f.market_id).decimals, 'wrong size precision');
      need(f.role === 'taker' || f.role === 'maker', 'missing maker or taker role');
    }
    // One fee of 2 basis points on the larger taker notional, never one for each leg. A maker's leg
    // counts zero.
    const taken = step.fills.map((f) => f.role === 'taker' ? notional(f.delta, f.price, f.decimals) : 0n);
    const charge = taken.reduce((a, b) => a > b ? a : b);
    const fee = String(charge / BigInt(v.settle.scale) * FEE_BPS / 10_000n);
    need(step.fee === fee, 'the fee is not 2 basis points of the larger taker notional');
    need(await readText('perpMinimumFee', step.fills, v.settle.scale) === fee, 'the wallet library counts another fee');
    checkClock(ctx, step.time, step.height);

    const marks = await readMarks(ctx, v.state, v.aux, step.fills.map((f) => f.market_id));
    const state = await readJson('perpAdmit', riskOf(v, v.state, marks), v.state, step);
    if (cross) {
      // A pair closed after its ratio moved is checked against the one this wallet opened. The
      // venue cannot name it.
      const undoes = (a, b) => a.market_id === b.market_id && big(a.delta) === -big(b.delta);
      const opening = p.reduce_only ? v.cross_openings.find(([a, b]) => undoes(a, base) && undoes(b, hedge)) ?? null : null;
      await verify('perpVerifyCrossTransition', v.state, state, step, v.settle.scale, opening);
    } else {
      await verify('perpVerifyTransition', v.state, state, step, v.settle.scale);
    }
    need(big(state.state_seq) === big(v.state.state_seq) + 1n, 'not the next state');
    const held = (id) => v.state.positions.find((x) => x.market_id === id)?.quantity ?? '0';
    return {
      review: { ...reviewOf(v.vault_id, v.epoch, v.state.state_seq, { asset: v.settle.id, atoms: fee }, await marginOf(riskOf(v, state, marks), state)),
        fills: step.fills.map((f) => ({ marketId: f.market_id, delta: f.delta, price: f.price, aggressor: f.role === 'taker', before: held(f.market_id) })),
        fee_bps: Number(FEE_BPS), settle_decimals: v.settle.precision },
      operation: await withDigest(ctx, { kind: 'step', vault_id: v.vault_id, epoch: v.epoch, state, step, trader_key: v.trader_key, clearing_key: v.clearing_key }),
    };
  }

  // quote: { vault_id, trader_key, clearing_key, reserve, liq_bond_atoms, time, height, transaction }
  async function buildOpen(ctx) {
    const { params: p, quote: q, policy } = ctx;
    const settle = settlementOf(policy, p.asset);
    // With a key of the venue's as the trader's, both signatures of the new vault would be its own.
    const own = id32(await perp.traderKey({ origin: ctx.origin }), 'trader key');
    const clearing = id32(q.clearing_key, 'clearing key');
    need(q.trader_key === own && clearing !== own, 'the vault is not for a key of this wallet');
    checkClock(ctx, q.time, q.height);
    const state = { state_seq: '0', state_time_s: q.time, min_seq_height: q.height, trader: p.amount, reserve: q.reserve, fees: '0',
      release_bond: '0', realized_pnl_usd: '0', aux: [], pledge: null, positions: [] };
    await verify('perpValidatePortfolio', state, totalOf(state), '0');
    const vault = { settle, fee_floor: '0', liq_bond_atoms: q.liq_bond_atoms, aux: [], btc_credit_active: false };
    const operation = await withDigest(ctx, { kind: 'open', origin: ctx.origin, vault_id: q.vault_id, epoch: '0', state, settle_asset: settle.id,
      liq_bond_atoms: q.liq_bond_atoms, trader_key: own, clearing_key: clearing, transaction: q.transaction });
    const { fee } = await readTransaction(operation);
    return { review: reviewOf(q.vault_id, '0', '0', fee, await marginOf(riskOf(vault, state, []), state)), operation };
  }

  // quote: { time, height, transaction, oracle }
  async function buildSplice(ctx) {
    const { params: p, quote: q, vault: v } = ctx;
    need(p.asset === v.settle.id, 'the vault settles in another asset');
    const out = p.direction === 'withdraw';
    const trader = big(v.state.trader) + (out ? -1n : 1n) * big(p.amount);
    need(trader >= 0n, 'the vault holds less than that');
    const marks = await readMarks(ctx, v.state, v.aux);
    const next = await nextEpoch(ctx, marks, q.time, q.height, { trader: String(trader) });
    const margin = await marginOf(riskOf(next.vault, next.state, marks), next.state);
    need(!out || big(margin) >= 0n, 'the open positions need this margin');
    const operation = await withDigest(ctx, { kind: p.direction, vault_id: v.vault_id, epoch: String(big(v.epoch) + 1n), state: next.state,
      settle_asset: v.settle.id, amount: p.amount, trader_key: v.trader_key, clearing_key: v.clearing_key, transaction: q.transaction });
    const { fee } = await readTransaction(operation);
    return { review: reviewOf(v.vault_id, v.epoch, v.state.state_seq, fee, margin), operation };
  }

  // quote: { btc_vault, btc_outpoint, clearing_btc_spk, h_fund, transaction, oracle }, `btc_vault`
  // being SWK's L1BtcMarginVault. This locks the bitcoin; a later splice registers it, and the
  // margin shown is the one from then on, its release bond taken out of the vault's own collateral.
  async function buildPledge(ctx) {
    const { params: p, quote: q, vault: v, policy } = ctx;
    need(v.state.pledge === null, 'the vault has a pledge already');
    const b = q.btc_vault;
    need(b.vault_id === v.vault_id && b.trader === v.trader_key && b.clearing === v.clearing_key, 'the Bitcoin lock is for another vault');
    need(same(b.oracles, policy.committee), 'the Bitcoin lock names another oracle committee');
    const marks = await readMarks(ctx, v.state, v.aux, [0]);
    const price = markOf(marks, 0);
    // The amount, the script and the price are the wallet's own.
    const { script_pubkey } = await readJson('perpVaultSpendInfo', b);
    const pledge = await readJson('perpRegisterPledge', { vault: b, btc_outpoint: q.btc_outpoint, coin: { value: p.sats, script_pubkey },
      clearing_btc_spk: q.clearing_btc_spk, h_fund: q.h_fund, initial_price: price, settle_scale: v.settle.scale });
    id32((await readJson('perpValidatePledge', pledge)).hash, 'pledge hash');
    need(pledge.v_btc_sat === p.sats, 'the Bitcoin lock is for another amount');
    const bond = pledge.b_rel_min_atoms, trader = big(v.state.trader) - big(bond);
    need(trader >= 0n, 'the vault cannot cover the release bond');
    const next = await nextEpoch(ctx, marks, v.state.state_time_s, v.state.min_seq_height, { trader: String(trader), release_bond: bond, pledge });
    const operation = { kind: 'pledge', vault_id: v.vault_id, epoch: v.epoch, pledge, script_pubkey, sats: p.sats, transaction: q.transaction };
    const facts = await readTransaction(operation);
    need(facts.fund_height === q.h_fund, 'the Bitcoin lock is for another height');
    return {
      review: { ...reviewOf(v.vault_id, v.epoch, v.state.state_seq, facts.fee, await marginOf(riskOf(next.vault, next.state, marks, true), next.state)),
        fund_height: q.h_fund, longstop: b.h_btc_longstop, btc_price: price, btcFeeSats: facts.btc_fee_sats },
      operation,
    };
  }

  // quote: { transaction, oracle }
  async function buildExit(ctx) {
    const { quote: q, vault: v } = ctx;
    const marks = await readMarks(ctx, v.state, v.aux);
    const gross = v.state.positions.reduce((sum, x) => sum + notional(x.quantity, markOf(marks, x.market_id), marketOf(ctx.policy, x.market_id).decimals), 0n);
    const operation = { kind: 'exit', vault_id: v.vault_id, epoch: v.epoch, state: v.state, signatures: v.signatures, transaction: q.transaction };
    const { fee } = await readTransaction(operation);
    return { review: { ...reviewOf(v.vault_id, v.epoch, v.state.state_seq, fee, await marginOf(riskOf(v, v.state, marks), v.state)), notional_usd: String(gross) }, operation };
  }

  const buildVault = (method, build) => async ({ origin, params, quote, at }) => {
    const policy = await readPolicy(), vault = await readVault(origin, policy);
    if ((method === 'openPerpAccount') !== (vault === null)) {
      // With a kept quote this was approved already, so the vault changed in the meantime.
      throw (quote ? mismatch : unavailable)(vault ? 'this site has a vault already' : 'this site has no vault');
    }
    const ctx = { origin, params, at, policy, vault };
    ctx.quote = quote ?? await take(() => perp.quote({ method, params, vault }));
    return { ...await build(ctx), quote: ctx.quote };
  };

  // What the seller's transactions really say has to be what the site asked for.
  const buildSwap = (method, desk) => async ({ params: p, quote: kept }) => {
    const quote = kept ?? await take(() => desk.quote({ method, params: p }));
    const f = await take(() => desk.verify({ method, params: p, quote }));
    const t = p.paylock || p.paylock_covenant, c = p.paylock_covenant, secret = method === 'dexSwapConfidentialBtc';
    need(f.side === p.side && id32(f.base, 'asset') === p.base && f.atoms === p.takeBase && f.price_sat === t.priceSat, 'the swap is not the one asked for');
    need(f.fee_mode === t.feeMode && f.confidential === secret, 'the swap has other terms');
    need(!secret || f.supervised === false, 'a supervised asset cannot be swapped confidentially');
    const prepaid = t.feeMode === 'PREPAID_CREDIT';
    if (prepaid) {
      const credit = id32(await credits.assetOf('BTC'), 'credit asset');
      need(id32(f.credit.asset, 'credit asset') === credit && credit !== p.base && f.credit.atoms === t.priceSat, 'the fee credit in escrow is wrong');
    }
    need(c ? f.covenant.price_num === c.priceSatNum && f.covenant.price_den === c.priceSatDen && f.covenant.min_lot === c.minLot &&
      id32(f.covenant.bond.asset, 'bond asset') === c.bond.asset && f.covenant.bond.atoms === c.bond.atoms : !f.covenant, 'the covenant has other terms');
    return {
      quote,
      review: { floor: f.floor, deadline: f.deadline, btcFeeSats: f.btc_fee_sats, fee: { asset: f.fee.asset, atoms: f.fee.atoms },
        confidential: f.confidential, ...(prepaid ? {} : { dripAtoms: f.drip_atoms }) },
      operation: { kind: 'swap', params: p, quote, facts: f },
    };
  };

  // ---- once approved. `guarded` runs an adapter that signs, and hands it live() ----
  async function sendSwap(desk, operation, guarded) {
    const { swapId, state } = await guarded((live) => desk.commit({ operation, live }));
    if (!SWAP_STATES.includes(state)) throw failed('unknown swap state');
    return { swapId: id32(swapId, 'swap id'), state };
  }
  async function sendVault(operation, guarded) {
    let signatures = null;
    if (operation.digest) {
      signatures = snapshot(await guarded((live) => perp.cosign({ operation, live })));
      await verifySignatures(operation.state, operation.genesis, operation.vault_id, operation.epoch, operation, signatures);
    }
    // A co-signed step is in force already, so it is kept whatever happened meanwhile. A vault's
    // transaction is not: it is not sent once the wallet was locked, and never before the state
    // that gets the money back carries both signatures.
    if (operation.kind === 'step') {
      const kept = answered(await perp.commit({ operation, signatures, live: () => {} }));
      if (kept.state_seq !== operation.state.state_seq) throw failed('the new state was not kept');
      return { filled: String(abs(big(operation.step.fills[0].delta))), state_seq: operation.state.state_seq };
    }
    if (signatures) await guarded(async (live) => live());
    const { txid } = await guarded((live) => perp.commit({ operation, signatures, live }));
    return { txid: id32(txid, 'transaction id') };
  }

  function signingHook(method, build, send) {
    function readIntent(raw) {
      const intent = snapshot(raw);
      need(intent.method === method && typeof intent.origin === 'string' && intent.origin, 'not a request for this hook');
      return { origin: intent.origin, params: snapshot(normalize(method, intent.params)) };
    }
    // `id` is of one preparation alone. The same terms prepared again are another commitment, with
    // an expiry of its own. `terms` is what the two have in common.
    function finish(id, origin, params, built) {
      const review = snapshot(built.review), operation = snapshot(built.operation);
      const terms = hash([origin, method, params, review, operation]);
      return { review, operation, terms, commitment: hash(['seqdex-hooks/1', id, terms]) };
    }
    // A builder's figures have to make an approval before one is ever shown. This is the provider's
    // digest for exactly that approval, so confirm knows it from any other.
    async function digestOf(origin, params, review, commitment) {
      await meta.ready;
      let display;
      try { display = approvalDisplay(meta, origin, method, params, review); } catch (e) { throw mismatch(e.message); }
      return hash([{ origin, method, params, review, commitment }, display]);
    }
    function checkStill(rec) {
      need(signedIn() === rec.session, 'the wallet changed');
      const t = now();
      need(t >= rec.at && t < rec.expires, 'the quote expired');
    }

    async function prepare(raw) {
      const held = signedIn(), at = now();
      const { origin, params } = readIntent(raw);
      const built = await build({ origin, params, at });
      const id = randomBytes(16).toString('hex');
      const { review, terms, commitment } = finish(id, origin, params, built);
      const digest = await digestOf(origin, params, review, commitment);
      const ends = built.quote.expires_at;
      need(ends === undefined || Number.isSafeInteger(ends), 'unreadable quote expiry');
      const rec = { id, terms, method, origin, params, review, digest, quote: built.quote, session: held, at, expires: Math.min(at + ttlMs, ends ?? Infinity) };
      checkStill(rec);
      for (const [k, r] of pending) if (now() >= r.expires) pending.delete(k);
      pending.set(commitment, rec);
      return { params, review, commitment };
    }

    async function signApproved(said, rec) {
      let operation;
      // Nothing is signed in here. Every refusal says so, except that what is unavailable stays that.
      try {
        need(rec && rec.method === method, 'no such quote');
        const { origin, params } = readIntent(said);
        need(origin === rec.origin && same(params, rec.params) && same(said.review, rec.review), 'the approval is for other terms');
        need(said.digest === rec.digest, 'the approval showed something else');
        checkStill(rec);
        const again = finish(rec.id, origin, params, await build({ origin, params, at: rec.at, quote: rec.quote }));
        need(again.commitment === said.commitment, 'the operation changed');
        operation = again.operation;
        checkStill(rec);
      } catch (e) {
        throw isUnavailable(e) ? e : mismatch(e?.message || 'unreadable approval');
      }
      // The same quote prepared more than once is still one quote: the other approvals of it end here.
      for (const [k, r] of pending) if (r.terms === rec.terms) pending.delete(k);
      // From here on only the guard's own refusal, before it first let a signature through, can
      // promise that nothing was signed.
      let passed = false, refusal = null;
      const guarded = async (run) => {
        let asked = false;
        const out = await run(() => {
          try { checkStill(rec); } catch (e) { if (!passed) refusal = e; throw e; }
          passed = asked = true;
        });
        if (!asked) throw failed('signed without checking the wallet');
        return answered(out);
      };
      try {
        return await send(operation, guarded);
      } catch (e) {
        if ((refusal && e === refusal) || (!passed && !refusal && isUnavailable(e))) throw e;
        throw failed('the outcome is not known');
      }
    }

    async function confirm(raw) {
      let said, commitment;
      try {
        said = snapshot(raw);
        ({ commitment } = said);
      } catch { throw mismatch('unreadable approval'); }
      // Looked up only in its turn, so that the approval before it can have ended this one.
      return inTurn(() => {
        const rec = pending.get(commitment);
        pending.delete(commitment);   // an approval is used once, whatever comes of it
        return signApproved(said, rec);
      });
    }
    return Object.freeze({ prepare, confirm });
  }

  // ---- the two silent reads ----
  const readHook = (method, read) => async (raw) => {
    const held = signedIn();
    const intent = snapshot(raw);
    need(intent.method === method && typeof intent.origin === 'string' && intent.origin, 'not a request for this hook');
    const out = await read(normalize(method, intent.params), intent.origin);
    need(signedIn() === held, 'the wallet changed');
    return out;
  };
  async function readCredits({ asset }) {
    const creditAsset = hex(await credits.assetOf(asset), 'credit asset');
    const { available, locked } = await take(() => credits.balance(creditAsset));
    return creditResult({ asset }, { asset, creditAsset, availableAtoms: available, lockedAtoms: locked });
  }
  // A site without a vault gets an empty account, which is what SeqDEX offers to open one on
  // (seqdex-web's shared/perp-account.js).
  async function readAccount(_, origin) {
    const policy = await readPolicy(), v = await readVault(origin, policy);
    if (!v) {
      if (!policy.settlement.length) throw unavailable('no settlement asset');
      const { ticker, precision } = policy.settlement[0];
      return accountResult({ settle: { ticker, decimals: precision, balance: '0' }, realized_pnl_usd: '0', collateral: [], btc_pledge: null, positions: [] });
    }
    const { state, settle, aux } = v;
    return accountResult({
      settle: { ticker: settle.ticker, decimals: settle.precision, balance: state.trader },
      realized_pnl_usd: state.realized_pnl_usd,
      collateral: state.aux.map((c, i) => ({ market_id: aux[i].market_id, balance: c.balance, init_bps: aux[i].init_weight_bps, maint_bps: aux[i].maint_weight_bps })),
      btc_pledge: state.pledge && { sats: state.pledge.v_btc_sat, credit_active: v.btc_credit_active },
      positions: state.positions.map((x) => ({ market_id: x.market_id, size: x.quantity, entry_price: x.entry_price, entry_funding: x.entry_funding })),
    });
  }

  // The provider asks for these two around every request. A wallet that locks or changes is then
  // refused there too, before a hook is reached.
  const hooks = { unlocked: () => isSession(session()), walletGen: () => session() };
  const shows = has(meta, ['name', 'fmt']);
  for (const [method, desk] of [['dexFillPayLock', paylock], ['dexSwapConfidentialBtc', confidential]]) {
    if (shows && has(desk, ['quote', 'verify', 'commit']) && has(credits, ['assetOf'])) {
      hooks[method] = signingHook(method, buildSwap(method, desk), (operation, guarded) => sendSwap(desk, operation, guarded));
    }
  }
  if (has(credits, ['assetOf', 'balance'])) hooks.getFeeCreditStatus = readHook('getFeeCreditStatus', readCredits);
  if (has(perp, ['policy', 'vault', 'traderKey', 'quote', 'verifyTransaction', 'cosign', 'commit']) && has(wasm, VERIFIERS)) {
    hooks.getPerpAccount = readHook('getPerpAccount', readAccount);
    const builders = { openPerpAccount: buildOpen, placePerpOrder: buildOrder, splicePerpAccount: buildSplice,
      pledgePerpBtc: buildPledge, exitPerpAccount: buildExit };
    for (const [method, build] of shows ? Object.entries(builders) : []) {
      hooks[method] = signingHook(method, buildVault(method, build), sendVault);
    }
  }
  return Object.freeze(hooks);
}
