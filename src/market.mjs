// Market and limit orders between two Sequentia assets, settled from a Sequentia Core
// wallet: `placeOrder`, `getOrders` and `cancelOrder` of the provider protocol.
//
// The book is the on-chain relay's covenant orders, both ways round, read by this
// daemon itself (the site's numbers are never used). The plan is the extension's own
// arithmetic (vendor/market-plan.js), so the two wallets take the same orders for the
// same request. Each order taken is one transaction that pays its maker on the chain and
// this wallet in the same transaction, or nothing: SeqDEX's taker (`seqob-cli covfill`)
// builds it, checks the order against the chain, and has the Core wallet sign its own
// inputs. What a limit order does not fill rests as a covenant order funded from the
// Core wallet, its maker credits paid to a taproot address of that wallet, listed on
// the relay by this daemon once its funding is in a block. Every fee is paid in the
// asset the wallet gives.
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { planTrade, restTerms, orderProgress, readOrderOptions, withMinFill, worstPrice, fallThrough, MAX_ORDERS_PER_TRADE } from '../vendor/market-plan.js';
import { planPlaceOrder, postExisting, planRefund } from '../vendor/covenant-order.js';
import { orderExpiryTime, isTimeLock, lockState } from '../vendor/covenant-flow.js';
import { leafHash, serializeExplicitTx, deriveTaptreeForSpk, bytesToHex, hexToBytes } from '../vendor/covenant.js';
import { secp256k1, schnorr, sha256 } from '../vendor/btc.js';
import * as seqob from '../vendor/seqob.js';
import { amountToAtoms, atomsToDecimalString } from './rpc.mjs';
import { run } from './tools.mjs';
import { Rejected } from './approve.mjs';

export const ORDER_SECONDS = 86400;
const FILL_VSIZE = 1500n;
const FUND_VSIZE = 500n;
const REF_FEERATE_KVB = 2000n;   // rfa per 1000 vB, before the node's own floor
const big = (v) => BigInt(v ?? 0);
const ceilDiv = (a, b) => (a + b - 1n) / b;
const hex = (b) => Buffer.from(b).toString('hex');
const rev = (h) => String(h).match(/../g).reverse().join('');
const isHex64 = (s) => typeof s === 'string' && /^[0-9a-f]{64}$/.test(s);

const FIAT_QUOTE_RANK = Object.freeze({
  USDX: 1000,
  EURX: 950,
  USDC: 930,
  'USDC.E': 925,
  USDT: 920,
  USD: 915,
  FEEUSD: 910,
  EURC: 905,
  'EURC.E': 900,
});

function parsePositiveAtoms(raw, msg) {
  if (typeof raw === 'bigint') {
    if (raw > 0n) return raw;
    throw new Error(msg);
  }
  if (typeof raw === 'number') {
    if (Number.isSafeInteger(raw) && raw > 0) return BigInt(raw);
    throw new Error(msg);
  }
  if (typeof raw === 'string' && /^\d+$/.test(raw)) {
    const v = BigInt(raw);
    if (v > 0n) return v;
  }
  throw new Error(msg);
}

function normOrientationAsset(v) {
  if (v === 'BTC') return 'BTC';
  if (typeof v === 'string' && /^[0-9a-fA-F]{64}$/.test(v)) return v.toLowerCase();
  return null;
}

function fiatQuoteRank(asset, meta) {
  if (!meta || !asset || asset === 'BTC') return 0;
  const tk = String(meta.ticker(asset) || '').toUpperCase();
  return FIAT_QUOTE_RANK[tk] || 0;
}

function naturalInverted(base, quote, meta) {
  return fiatQuoteRank(base, meta) > fiatQuoteRank(quote, meta);
}

// Resolves how an order's headline and Open orders view should orient its pair.
// Any caller-supplied orientation hint (`display_base`/`display_quote`,
// `displayBase`/`displayQuote`, `display_pair`/`displayPair`, or boolean `inverted`)
// is validated strictly against the canonical `{ base, quote }` pair: spoofed,
// partial, non-matching, or contradictory hints are ignored in favor of the
// canonical pair. When no hint is supplied, falls back to natural fiat-stablecoin
// quote orientation (for example, BTC / USDX when base is USDX).
export function resolveDisplayOrientation({ base, quote, params, meta } = {}) {
  const baseNorm = normOrientationAsset(base);
  const quoteNorm = normOrientationAsset(quote);
  const canonical = { base: baseNorm || base, quote: quoteNorm || quote, inverted: false, source: 'canonical' };
  if (!baseNorm || !quoteNorm || baseNorm === quoteNorm) return canonical;

  const matchPair = (db, dq) => {
    const b = normOrientationAsset(db);
    const q = normOrientationAsset(dq);
    if (!b || !q) return null;
    if (b === baseNorm && q === quoteNorm) return false;
    if (b === quoteNorm && q === baseNorm) return true;
    return null;
  };

  const p = params && typeof params === 'object' ? params : {};
  const ignored = { base: baseNorm, quote: quoteNorm, inverted: false, source: 'ignored' };
  const verdicts = [];

  if (p.display_base !== undefined || p.display_quote !== undefined) {
    const v = matchPair(p.display_base, p.display_quote);
    if (v === null) return ignored;
    verdicts.push(v);
  }
  if (p.displayBase !== undefined || p.displayQuote !== undefined) {
    const v = matchPair(p.displayBase, p.displayQuote);
    if (v === null) return ignored;
    verdicts.push(v);
  }
  if (p.display_pair !== undefined) {
    const v = p.display_pair && typeof p.display_pair === 'object' ? matchPair(p.display_pair.base, p.display_pair.quote) : null;
    if (v === null) return ignored;
    verdicts.push(v);
  }
  if (p.displayPair !== undefined) {
    const v = p.displayPair && typeof p.displayPair === 'object' ? matchPair(p.displayPair.base, p.displayPair.quote) : null;
    if (v === null) return ignored;
    verdicts.push(v);
  }
  if (p.inverted !== undefined) {
    if (typeof p.inverted !== 'boolean') return ignored;
    verdicts.push(p.inverted);
  }

  if (verdicts.length > 0) {
    const first = verdicts[0];
    if (verdicts.some((v) => v !== first)) return ignored;
    return {
      base: first ? quoteNorm : baseNorm,
      quote: first ? baseNorm : quoteNorm,
      inverted: first,
      source: 'hint',
    };
  }

  const inv = naturalInverted(baseNorm, quoteNorm, meta);
  return {
    base: inv ? quoteNorm : baseNorm,
    quote: inv ? baseNorm : quoteNorm,
    inverted: inv,
    source: inv ? 'natural' : 'canonical',
  };
}

function fmtScaledBigInt(atoms, decimals) {
  const a = BigInt(atoms);
  if (decimals === 0) return a.toString();
  const u = 10n ** BigInt(decimals);
  const i = a / u;
  const f = (a % u).toString().padStart(decimals, '0').replace(/0+$/, '');
  return i.toString() + (f ? '.' + f : '');
}

// Formats the reciprocal of a canonical limit price (`priceAtoms` of canonical quote
// per 10^basePrec atoms of canonical base) in viewQuote (canonical base) units per
// whole viewBase (canonical quote). Exact when terminating; otherwise prefixed with
// '~' and rounded conservatively (down for view sell, up for view buy).
export function formatInvertedPrice(priceAtoms, { basePrec = 8, quotePrec = 8, viewSide = 'sell' } = {}) {
  const p = big(priceAtoms);
  if (p <= 0n) throw new Error('the price must be more than zero');
  const bp = Number.isInteger(basePrec) && basePrec >= 0 && basePrec <= 18 ? basePrec : 8;
  const qp = Number.isInteger(quotePrec) && quotePrec >= 0 && quotePrec <= 18 ? quotePrec : 8;
  const roundUp = viewSide === 'buy';
  const maxDecimals = Math.max(bp, 18);

  let d = bp;
  let num = 10n ** BigInt(qp + d);
  let q = num / p;
  let rem = num % p;

  if (rem === 0n) {
    return fmtScaledBigInt(q, d);
  }

  // Check whether the reciprocal terminates cleanly within maxDecimals (e.g. 1/64 = 0.015625)
  // so exact finite decimals are never unnecessarily rounded.
  let probeD = d;
  let probeNum = num;
  while (probeD < maxDecimals) {
    probeD++;
    probeNum *= 10n;
    if (probeNum % p === 0n) {
      return fmtScaledBigInt(probeNum / p, probeD);
    }
  }

  if (q === 0n) {
    // Sub-atom non-terminating reciprocal at basePrec: extend decimal places (capped at
    // maxDecimals) so a positive price never renders as 0.
    while (d < maxDecimals) {
      d++;
      num *= 10n;
      q = num / p;
      rem = num % p;
      if (q >= 1000n) break;
    }
  }

  if (q === 0n) {
    return '<0.' + '0'.repeat(d - 1) + '1';
  }
  const rounded = roundUp ? q + 1n : q;
  return '~' + fmtScaledBigInt(rounded, d);
}

function invertedPriceAtoms(priceAtoms, { basePrec = 8, quotePrec = 8, viewSide = 'sell' } = {}) {
  const p = big(priceAtoms);
  if (p <= 0n) return null;
  const bp = Number.isInteger(basePrec) && basePrec >= 0 && basePrec <= 18 ? basePrec : 8;
  const qp = Number.isInteger(quotePrec) && quotePrec >= 0 && quotePrec <= 18 ? quotePrec : 8;
  const num = 10n ** BigInt(qp + bp);
  const q = viewSide === 'buy' ? ceilDiv(num, p) : num / p;
  return q > 0n ? q.toString() : null;
}

function concatBytes(...arrs) {
  let n = 0; for (const a of arrs) n += a.length;
  const out = new Uint8Array(n);
  let o = 0; for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
}
function compactSize(n) {
  if (n < 0xfd) return Uint8Array.of(n);
  if (n <= 0xffff) return Uint8Array.of(0xfd, n & 0xff, (n >> 8) & 0xff);
  if (n <= 0xffffffff) return Uint8Array.of(0xfe, n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >> 24) & 0xff);
  const b = new Uint8Array(9); b[0] = 0xff; let v = BigInt(n);
  for (let i = 1; i < 9; i++) { b[i] = Number(v & 0xffn); v >>= 8n; }
  return b;
}
const serVarBytes = (b) => concatBytes(compactSize(b.length), b);
const u32le = (n) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n >>> 0, true); return b; };
function explicitValue(atoms) {
  const x = BigInt(atoms);
  if (x < 0n || x >= (1n << 63n)) throw new Error('value out of range');
  const v = new Uint8Array(9); v[0] = 1;
  let rem = x;
  for (let j = 8; j >= 1; j--) { v[j] = Number(rem & 0xffn); rem >>= 8n; }
  return v;
}
const serExplicitOut = (o) => concatBytes(Uint8Array.of(1), o.asset, explicitValue(o.value), Uint8Array.of(0), serVarBytes(o.script));
const TAP_SIGHASH_TAG = sha256(new TextEncoder().encode('TapSighash/elements'));

// Builds and signs the single-input Elements Tapscript REFUND transaction reclaiming
// an expired resting-order covenant UTXO back to `destSpkHex`, paying `feeAtoms` in
// the locked asset itself.
export function buildRefundTx({ order, txid, vout, lockedAtoms, feeAtoms, destSpkHex, genesisHex, refundPriv, spkHex }) {
  const locked = big(lockedAtoms), fee = big(feeAtoms);
  const txidNorm = String(txid || '').toLowerCase();
  const genesisNorm = String(genesisHex || '').toLowerCase();
  if (!isHex64(txidNorm)) throw new Error('refund txid must be 64-hex');
  if (!Number.isInteger(vout) || vout < 0 || (vout & ~0x3fffffff) !== 0) throw new Error('invalid refund vout');
  if (!isHex64(genesisNorm)) throw new Error('genesis block hash must be 64-hex');
  if (fee <= 0n || locked <= fee) throw new Error('what is left of this order is worth less than the fee to take it back');
  const destScript = hexToBytes(String(destSpkHex || '').toLowerCase());
  if (!destScript.length) throw new Error('refund destination script cannot be empty');
  const recipe = planRefund(order, { txid: txidNorm, vout, locked, ...(spkHex ? { spkHex } : {}) });
  const spkBytes = hexToBytes(recipe.covenantSpkHex);
  const assetWire = hexToBytes(recipe.covenantAsset);
  if (assetWire.length !== 32) throw new Error('covenant asset must be 32 bytes');
  const lockTime = recipe.expiryLocktime >>> 0;
  const sequence = 0xfffffffe;
  const outs = [
    { asset: assetWire, value: locked - fee, script: destScript },
    { asset: assetWire, value: fee, script: new Uint8Array(0) },
  ];
  const gen = hexToBytes(genesisNorm).reverse();
  const ss = concatBytes(
    gen, gen,
    Uint8Array.of(0x00),
    u32le(2),
    u32le(lockTime),
    sha256(Uint8Array.of(0x00)),
    sha256(concatBytes(hexToBytes(txidNorm).reverse(), u32le(vout))),
    sha256(concatBytes(Uint8Array.of(1), assetWire, explicitValue(locked))),
    sha256(serVarBytes(spkBytes)),
    sha256(u32le(sequence)),
    sha256(Uint8Array.of(0x00)),
    sha256(Uint8Array.of(0x00, 0x00)),
    sha256(concatBytes(...outs.map(serExplicitOut))),
    sha256(new Uint8Array(2 * outs.length)),
    Uint8Array.of(0x02),
    u32le(0),
    leafHash(recipe.tap.refundLeaf),
    Uint8Array.of(0x00),
    u32le(0xffffffff),
  );
  const sighash = sha256(concatBytes(TAP_SIGHASH_TAG, TAP_SIGHASH_TAG, ss));
  const priv = Uint8Array.from(refundPriv);
  const pubX = schnorr.getPublicKey(priv);
  if (bytesToHex(pubX) !== recipe.makerX) throw new Error('refund key does not match the order\'s refund pubkey');
  const sig = schnorr.sign(sighash, priv);
  if (!schnorr.verify(sig, sighash, pubX)) throw new Error('refund signature verification failed');
  const witness = [sig, recipe.tap.refundLeaf, recipe.tap.refundControlBlock];
  const { full, base } = serializeExplicitTx(2, [{ txid: txidNorm, vout, sequence, witness }], outs, lockTime);
  return {
    rawHex: bytesToHex(full),
    txid: bytesToHex(sha256(sha256(base)).reverse()),
    sighash: bytesToHex(sighash),
  };
}

export function market({ core, relay, seqobCli, datadir, meta, log = () => {} }) {
  const file = path.join(datadir, 'orders.json');
  const load = () => { try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return { orders: [], trades: [] }; } };
  const save = (s) => fs.writeFileSync(file, JSON.stringify(s, null, 2), { mode: 0o600 });
  const seedFile = path.join(datadir, 'maker.seed');
  if (!fs.existsSync(seedFile)) fs.writeFileSync(seedFile, crypto.randomBytes(32).toString('hex'), { mode: 0o600 });
  const seed = () => fs.readFileSync(seedFile, 'utf8').trim();
  // Two keys per resting order, both drawn from this daemon's own seed: the one that
  // signs its listing on the relay, and the one that alone can take it back after its
  // time. Neither is the Core wallet's.
  const keyOf = (purpose, id) => crypto.createHash('sha256').update(`sequentia-connect/${purpose}/${seed()}/${id}`).digest();
  const relayGet = async (p) => {
    const r = await fetch(relay + p, { cache: 'no-store' });
    if (r.status === 404) return null;
    if (!r.ok) throw new Error('the order book is unreachable right now (HTTP ' + r.status + ')');
    return r.json();
  };

  async function feeIn(asset, vsize) {
    const rates = await core.ncall('getfeeexchangerates');
    const rate = rates && rates[asset];
    let rateAtoms = 0n;
    try { if (rate != null) rateAtoms = BigInt(rate); } catch {}
    if (rateAtoms <= 0n) throw new Error('the network takes no fees in ' + meta.ticker(asset) + ' right now, and a trade pays its fees in the asset it gives');
    let floor = REF_FEERATE_KVB;
    try { const ni = await core.ncall('getnetworkinfo'); const f = amountToAtoms(ni.relayfee); if (f > floor) floor = f; } catch {}
    return ceilDiv(ceilDiv(floor * vsize, 1000n) * 100000000n, rateAtoms);
  }

  // The orders of one market, each at what it can be filled for now.
  async function offersOf(base, quote) {
    const out = [];
    for (const [b, q] of [[base, quote], [quote, base]]) {
      const j = await relayGet(`/v1/market/${b}/${q}/orderbook`);
      if (!j) continue;
      (j.offers || []).forEach((o, i) => {
        const st = (j.statuses || [])[i];
        if (st && st.active_amount != null) o = { ...o, offer_amount: String(st.active_amount), _signed_amount: o.offer_amount };
        out.push(o);
      });
    }
    return out;
  }

  async function heldAtoms(asset) {
    const u = await core.wcall('listunspent', [0, 9999999, [], false, { asset }]);
    return u.filter((x) => x.spendable !== false && (!x.amountblinder || /^0+$/.test(x.amountblinder))).reduce((s, x) => s + amountToAtoms(x.amount), 0n);
  }

  async function chainTip() {
    const c = await core.ncall('getblockchaininfo');
    return { height: Number(c.blocks) || 0, medianTime: Number(c.mediantime) || 0 };
  }
  async function tipMedianTime() {
    return (await chainTip()).medianTime;
  }

  // A one-use RPC door for the taker: a random user and password on a loopback port,
  // passed on to the Core wallet with this computer's real credentials, for the methods
  // a fill needs and nothing else, shut when the fill is done. The real credentials never
  // appear on a command line, which other users of the machine can read.
  const TAKER_METHODS = new Set(['getblockchaininfo', 'getnetworkinfo', 'getfeeexchangerates', 'gettxout', 'getrawtransaction', 'decoderawtransaction',
    'listunspent', 'lockunspent', 'getnewaddress', 'getaddressinfo', 'signrawtransactionwithwallet', 'testmempoolaccept', 'sendrawtransaction',
    'getrawmempool', 'getmempoolentry', 'getblockcount', 'getbestblockhash', 'decodescript', 'getsidechaininfo', 'dumpassetlabels', 'getblockhash', 'getblock', 'getblockheader', 'gettransaction', 'getbalances', 'getbalance']);
  async function takerDoor() {
    const user = 'connect', pass = crypto.randomBytes(24).toString('hex');
    const want = 'Basic ' + Buffer.from(`${user}:${pass}`).toString('base64');
    const seen = new Set();
    const srv = http.createServer(async (req, res) => {
      const chunks = []; for await (const c of req) chunks.push(c);
      const deny = (msg) => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ result: null, error: { code: -32601, message: msg }, id: 1 })); };
      if (req.headers.authorization !== want) { res.writeHead(401); res.end(); return; }
      let body; try { body = JSON.parse(Buffer.concat(chunks)); } catch { return deny('bad request'); }
      const one = async (b) => {
        if (!TAKER_METHODS.has(b.method)) return { result: null, error: { code: -32601, message: 'refused by sequentia-connect: ' + b.method }, id: b.id };
        seen.add(b.method);
        const onWallet = /^\/wallet\//.test(req.url);
        try { return { result: await core.call(b.method, b.params || [], { wallet: onWallet ? core.wallet : null, rawNumbers: true }), error: null, id: b.id }; }
        catch (e) { return { result: null, error: { code: e.code ?? -1, message: e.message }, id: b.id }; }
      };
      const out = Array.isArray(body) ? await Promise.all(body.map(one)) : await one(body);
      res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify(out));
    });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    return { url: `http://${user}:${pass}@127.0.0.1:${srv.address().port}`, seen, close: () => new Promise((r) => { srv.closeAllConnections?.(); srv.close(() => r()); }) };
  }

  async function fillOne(s, payAsset, feeAtoms, base, quote) {
    const door = await takerDoor();
    try {
      const o = s.offer;
      const args = ['covfill', '-relay', relay, '-base', o.pair.base_asset, '-quote', o.pair.quote_asset, '-offer-id', o.offer_id, '-maker-pubkey', o.maker_pubkey,
        '-amount', s.filled.toString(), '-seq-rpc', door.url, '-seq-wallet', core.wallet, '-fee-asset', payAsset, '-spend-fee', feeAtoms.toString(),
        '-max-pay', s.pays.toString()];
      const { stdout } = await run(seqobCli, args, { timeoutMs: 5 * 60_000 });
      const m = stdout.match(/SWAP SETTLED: txid ([0-9a-f]{64})/);
      if (!m) throw new Error('the taker did not say what it broadcast');
      log(`filled ${o.offer_id}: ${m[1]} (node methods used: ${[...door.seen].join(', ')})`);
      return m[1];
    } finally { await door.close(); }
  }

  // Checks the request and answers what the approval shows and what runs after it.
  async function prepare(params) {
    const { type, base, quote, side } = params || {};
    if (type !== 'market' && type !== 'limit') throw new Error("type must be 'market' or 'limit'");
    if (side !== 'buy' && side !== 'sell') throw new Error("side must be 'buy' or 'sell'");
    // A limit order's options (vendor/market-plan.js): post only, rest: false, min_fill, take_back_after.
    const opts = readOrderOptions(params, type);
    if (quote === 'BTC' || base === 'BTC') throw new Error('a trade against BTC settles over Lightning, which this connector does not trade on yet; nothing moved');
    if (!isHex64(base) || !isHex64(quote) || base === quote) throw new Error('base and quote must be two different 64-hex asset ids');
    const amount = parsePositiveAtoms(params.amount, 'the amount must be more than zero');
    const price = type === 'limit' ? parsePositiveAtoms(params.price, 'a limit order needs its price') : null;
    const [bp, qp] = await Promise.all([meta.precision(base), meta.precision(quote)]);
    const display = resolveDisplayOrientation({ base, quote, params, meta });
    const offers = await offersOf(base, quote);
    const plan = planTrade({ offers, base, quote, side, amount, price, basePrecision: bp, nowSec: Math.floor(Date.now() / 1000) });
    if (type === 'market' && !plan.slices.length) throw new Error('nothing on the book can be traded at this market right now');
    if (opts.postOnly && plan.slices.length) throw new Error('this order would trade at once; nothing was placed');
    if (type === 'limit' && !opts.rest && !plan.slices.length) throw new Error('nothing on the book reaches this price right now; nothing was placed');
    const rest = type === 'limit' && opts.rest && plan.baseLeft > 0n
      ? withMinFill(restTerms({ base, quote, side, baseLeft: plan.baseLeft, price, basePrecision: bp }), opts.minFill, { side, price, basePrecision: bp })
      : null;
    const restSecs = opts.takeBackAfter || ORDER_SECONDS;
    const restsFor = restSecs < 2 * 86400 ? Math.round(restSecs / 3600) + ' hour' : Math.round(restSecs / 86400) + ' day';
    const payAsset = plan.pay;
    const fillFee = await feeIn(payAsset, FILL_VSIZE);
    const restFee = rest ? await feeIn(rest.sell, FUND_VSIZE) : 0n;
    const gives = new Map();
    const add = (a, v) => gives.set(a, (gives.get(a) || 0n) + v);
    add(payAsset, plan.gave + fillFee * BigInt(plan.slices.length));
    if (rest) add(rest.sell, rest.sellAtoms + restFee);
    for (const [a, v] of gives) {
      const held = await heldAtoms(a);
      if (held < v) throw new Error(`this wallet holds ${meta.fmt(a, held)} ${meta.ticker(a)}, and the trade with its fees needs ${meta.fmt(a, v)}`);
    }
    const t = (a) => meta.ticker(a), f = (a, v) => meta.fmt(a, v);
    const viewBase = display.base;
    const viewQuote = display.quote;
    const viewSide = display.inverted ? (side === 'buy' ? 'sell' : 'buy') : side;
    const partialUnrested = !rest && plan.baseLeft > 0n;
    const viewAmount = display.inverted
      ? (viewSide === 'sell' ? plan.gave + (rest ? rest.sellAtoms : 0n) : plan.got + (rest ? rest.wantAtoms : 0n))
      : (partialUnrested ? plan.baseDone : amount);
    const viewPriceText = type === 'limit'
      ? (display.inverted ? formatInvertedPrice(price, { basePrec: bp, quotePrec: qp, viewSide }) : f(quote, price))
      : null;
    const lines = [
      `${viewSide === 'buy' ? 'Buy' : 'Sell'} ${f(viewBase, viewAmount)} ${t(viewBase)} ${type === 'limit' ? 'at ' + viewPriceText + ' ' + t(viewQuote) + ' each, or better' : 'at the market'}`,
      `Market: ${t(viewBase)} / ${t(viewQuote)}  (${viewBase.slice(0, 8)}… / ${viewQuote.slice(0, 8)}…)`,
      ...(plan.slices.length ? [`Takes ${plan.slices.length} order${plan.slices.length > 1 ? 's' : ''} on the book now:`, `  You give: ${f(plan.pay, plan.gave)} ${t(plan.pay)}`, `  You get:  ${f(plan.receive, plan.got)} ${t(plan.receive)}`,
        `  Fees:     ${f(payAsset, fillFee * BigInt(plan.slices.length))} ${t(payAsset)} (one transaction per order)`] : ['Takes nothing on the book now.']),
      ...(rest ? [`Rests on the book: sells ${f(rest.sell, rest.sellAtoms)} ${t(rest.sell)} for ${f(rest.want, rest.wantAtoms)} ${t(rest.want)}, funded now (fee ${f(rest.sell, restFee)} ${t(rest.sell)}),`,
        ...(opts.minFill != null ? [`  smallest fill ${f(rest.sell, rest.minLot)} ${t(rest.sell)}`] : []),
        `  filled by anyone at your price; what is left can be taken back after ${restsFor}${restsFor.startsWith('1 ') ? '' : 's'}`] : []),
      ...(partialUnrested ? [`The book holds only ${f(base, plan.baseDone)} ${t(base)} ${type === 'limit' ? 'at your price or better' : 'near the best price'}; the rest is not traded`] : []),
    ];
    return { plan, rest, payAsset, fillFee, restFee, lines, base, quote, side, type, price, amount, opts, display };
  }

  async function placeRest(p, origin) {
    const { rest } = p;
    const st = load();
    const id = seqob.randHex(16);
    let credit;
    try { credit = await core.wcall('getnewaddress', ['sequentia-connect credit', 'bech32m']); }
    catch (e) {
      if (/legacy wallet/i.test(e.message)) throw new Error('resting an order needs a descriptor wallet in Sequentia Core, whose taproot addresses receive what the order is paid: create one with createwallet and descriptors=true');
      throw e;
    }
    const info = await core.wcall('getaddressinfo', [credit]);
    if (Number(info.witness_version) !== 1 || !isHex64(info.witness_program)) throw new Error('the Core wallet gave no taproot address for the order\'s credits');
    const refundPriv = keyOf('refund', id);
    const makerX = hex(schnorr.getPublicKey(refundPriv));
    const expiry = orderExpiryTime(await tipMedianTime(), (p.opts && p.opts.takeBackAfter) || ORDER_SECONDS);
    const plan = planPlaceOrder({
      assetA: rev(rest.sell), assetB: rev(rest.want), sellAtoms: rest.sellAtoms, rateNum: rest.rateNum, rateDen: rest.rateDen, minLot: rest.minLot,
      expiryLocktime: expiry, makerProg: info.witness_program, makerX,
    });
    const address = (await core.ncall('decodescript', [plan.spkHex])).address;
    if (!address) throw new Error('the node cannot name the order\'s address');
    const offerPriv = keyOf('offer', id);
    const rec = {
      id, origin, at: Date.now(), market: { base: p.base, quote: p.quote }, side: p.side, price: String(p.price), base_amount: p.plan.baseLeft.toString(),
      display_inverted: Boolean(p.display && p.display.inverted),
      sell: rest.sell, want: rest.want, sell_atoms: rest.sellAtoms.toString(), want_atoms: rest.wantAtoms.toString(), rate_num: rest.rateNum.toString(), rate_den: rest.rateDen.toString(),
      min_lot: rest.minLot.toString(), expiry, maker_prog: info.witness_program, maker_x: makerX, credit_address: credit, spk: plan.spkHex,
      offer_id: id, maker_pubkey: hex(secp256k1.getPublicKey(offerPriv, true)), txid: null, vout: null,
    };
    st.orders.push(rec); save(st);
    let txid;
    try {
      txid = await core.call('sendtoaddress', {
        address, amount: atomsToDecimalString(rest.sellAtoms), assetlabel: rest.sell, fee_asset_label: rest.sell, replaceable: false, avoid_reuse: false,
      });
    } catch (e) {
      if (e && e.code != null) {
        const sErr = load();
        sErr.orders = sErr.orders.filter((o) => o.id !== id || o.txid != null);
        save(sErr);
      }
      throw e;
    }
    const tx = await core.wcall('getrawtransaction', [txid, true]).catch(() => null) || await core.ncall('getrawtransaction', [txid, true]);
    const vout = tx.vout.findIndex((o) => o.scriptPubKey && o.scriptPubKey.hex === plan.spkHex);
    if (vout < 0) throw new Error('the funding transaction ' + txid + ' pays no output to the order');
    const s2 = load(); const r2 = s2.orders.find((o) => o.id === id); Object.assign(r2, { txid, vout }); save(s2);
    return { id, txid, vout };
  }

  // Lists each order whose funding is in a block and that the relay does not list yet.
  async function progress() {
    const st = load();
    let changed = false;
    for (const rec of st.orders) {
      if (rec.withdrawn_txid || !rec.txid || rec.posted_at) continue;
      try {
        const tx = await core.wcall('gettransaction', [rec.txid]);
        if (!(tx.confirmations > 0)) continue;
        seqob.setSeqobBase(relay);
        const now = Math.floor(Date.now() / 1000);
        await postExisting({
          assetA: rev(rec.sell), assetB: rev(rec.want), sellAtoms: big(rec.sell_atoms), rateNum: big(rec.rate_num), rateDen: big(rec.rate_den), minLot: big(rec.min_lot),
          expiryLocktime: rec.expiry, makerProg: rec.maker_prog, makerX: rec.maker_x, txid: rec.txid, vout: rec.vout, offerId: rec.offer_id, makerPubkey: rec.maker_pubkey,
          nowUnix: now, ttlSecs: Math.max(60, Math.min(7 * 86400 - 60, rec.expiry - now - 60)),
        }, {
          fetchOutput: async (txid, vout) => {
            const t = await (tx.blockhash ? core.ncall('getrawtransaction', [txid, true, tx.blockhash]) : Promise.reject())
              .catch(() => core.wcall('getrawtransaction', [txid, true]))
              .catch(() => core.ncall('getrawtransaction', [txid, true]));
            const o = t && t.vout && t.vout[vout];
            return o ? { scriptPubKey: o.scriptPubKey.hex, asset: o.asset ?? null, value: o.value != null ? amountToAtoms(o.value).toString() : null } : null;
          },
          postCovenantOffer: (offer) => seqob.postCovenantOffer(offer, keyOf('offer', rec.id)),
        });
        rec.posted_at = now; rec.post_error = null; changed = true;
        log(`listed order ${rec.id} at ${rec.txid}:${rec.vout}`);
      } catch (e) {
        const m = String(e.message || e);
        if (/already/i.test(m)) { rec.posted_at = Math.floor(Date.now() / 1000); rec.post_error = null; }
        else rec.post_error = m;
        changed = true;
      }
    }
    if (changed) save(st);
  }

  async function fillsOf(a, b) {
    try { const j = await relayGet(`/v1/market/${a}/${b}/fills?limit=500`); return (j && j.fills) || []; } catch { return []; }
  }
  async function pairFills(a, b) {
    const [ab, ba] = await Promise.all([fillsOf(a, b), a === b ? Promise.resolve([]) : fillsOf(b, a)]);
    return ab.concat(ba);
  }

  return {
    progress,
    async placeOrder(params, ctx, approver) {
      const p = await prepare(params);
      const ok = await approver.ask({ title: 'A site asks to trade', origin: ctx.origin, lines: p.lines });
      if (!ok) throw new Rejected();
      const trade = {
        trade: seqob.randHex(12), at: Date.now(), origin: ctx.origin, market: { base: p.base, quote: p.quote }, side: p.side, type: p.type, kind: 'chain',
        display_inverted: Boolean(p.display && p.display.inverted), order: null, fills: [],
      };
      const failed = [];
      let filled = 0, gave = 0n, got = 0n;
      for (const s of p.plan.slices.slice(0, MAX_ORDERS_PER_TRADE)) {
        try {
          const txid = await fillOne(s, p.payAsset, p.fillFee, p.base, p.quote);
          filled++; gave += s.pays; got += s.filled;
          trade.fills.push({ txid, base: (p.side === 'buy' ? s.filled : s.pays).toString(), quote: (p.side === 'buy' ? s.pays : s.filled).toString() });
        } catch (e) { failed.push({ offer: s.offerId, error: e.message }); }
      }
      // An order that could not be taken leaves its part to the next orders the book lists, at
      // the worst approved price or better (a limit order's own price), for no more than the
      // approval gave for it and in no more orders than it showed (vendor/market-plan.js).
      const taken = p.plan.slices.slice(0, MAX_ORDERS_PER_TRADE);
      const failedSlices = taken.filter((s) => failed.some((f) => f.offer === s.offerId));
      let left = failedSlices.reduce((a, s) => a + (p.side === 'buy' ? s.filled : s.pays), 0n);
      if (left > 0n) {
        const tried = new Set(taken.map((s) => s.offerId));
        let budget = failedSlices.reduce((a, s) => a + s.pays, 0n);
        let room = taken.length - filled;
        const bound = p.type === 'limit' ? p.price : worstPrice(p.plan, p.side, await meta.precision(p.base));
        for (let pass = 0; pass < 2 && left > 0n && room > 0 && budget > 0n && bound != null; pass++) {
          const fp = fallThrough({ offers: await offersOf(p.base, p.quote), tried, base: p.base, quote: p.quote, side: p.side, amount: left, price: bound,
            basePrecision: await meta.precision(p.base), nowSec: Math.floor(Date.now() / 1000), budget, maxSlices: room });
          if (!fp.slices.length) break;
          for (const s of fp.slices) {
            tried.add(s.offerId);
            try {
              const txid = await fillOne(s, p.payAsset, p.fillFee, p.base, p.quote);
              filled++; gave += s.pays; got += s.filled; room--; budget -= s.pays;
              left -= p.side === 'buy' ? s.filled : s.pays;
              trade.fills.push({ txid, base: (p.side === 'buy' ? s.filled : s.pays).toString(), quote: (p.side === 'buy' ? s.pays : s.filled).toString() });
            } catch (e) { failed.push({ offer: s.offerId, error: e.message }); }
          }
        }
      }
      let order = null, orderError = null;
      if (p.rest) {
        try { order = (await placeRest(p, ctx.origin)).id; trade.order = order; }
        catch (e) { orderError = e.message; }
      }
      const st = load(); st.trades.push(trade); save(st);
      progress().catch(() => {});
      return { trade: trade.trade, filled, failed, order, order_error: orderError, gave: gave.toString(), got: got.toString() };
    },

    async getOrders(ctx) {
      await progress().catch(() => {});
      const st = load();
      const tip = await chainTip().catch(() => ({ height: 0, medianTime: 0 }));
      const orders = [];
      for (const rec of st.orders.filter((o) => o.origin === ctx.origin)) {
        const fills = rec.txid ? await pairFills(rec.sell, rec.want) : [];
        const pr = orderProgress(rec, fills);
        const lock = lockState(rec.expiry, tip);
        const baseOf = (sellAtoms) => (rec.side === 'sell' ? sellAtoms : ceilDiv(sellAtoms * big(rec.rate_num), big(rec.rate_den)));
        const state = rec.withdrawn_txid ? 'withdrawn' : (!rec.txid || !rec.posted_at) ? 'placing' : pr.holds === 0n ? (pr.final ? 'filled' : 'filling') : 'open';
        const canTakeBack = !rec.withdrawn_txid && pr.holds > 0n && !!rec.txid && rec.vout != null && lock.known && lock.open;
        const canonBase = rec.market.base;
        const canonQuote = rec.market.quote;
        const [bp, qp] = await Promise.all([meta.precision(canonBase), meta.precision(canonQuote)]);
        const canonFilled = rec.side === 'sell' ? pr.filled : (baseOf(pr.filled) > big(rec.base_amount) ? big(rec.base_amount) : baseOf(pr.filled));
        const displayInverted = typeof rec.display_inverted === 'boolean'
          ? rec.display_inverted
          : naturalInverted(canonBase, canonQuote, meta);
        let display;
        if (!displayInverted) {
          display = {
            inverted: false,
            market: { base: canonBase, quote: canonQuote },
            side: rec.side,
            amount: rec.base_amount,
            filled: canonFilled.toString(),
            price: rec.price,
            price_text: big(rec.price) > 0n ? meta.fmt(canonQuote, big(rec.price)) : null,
          };
        } else {
          const dSide = rec.side === 'buy' ? 'sell' : 'buy';
          const dAmount = dSide === 'sell' ? big(rec.sell_atoms) : big(rec.want_atoms);
          let dFilled;
          if (dSide === 'sell') {
            dFilled = pr.filled > dAmount ? dAmount : pr.filled;
          } else {
            const credited = pr.credited > 0n
              ? pr.credited
              : (pr.filled > 0n ? ceilDiv(pr.filled * big(rec.rate_num), big(rec.rate_den)) : 0n);
            dFilled = credited > dAmount ? dAmount : credited;
            if (pr.holds > 0n && dFilled >= dAmount) {
              dFilled = dAmount > 0n ? dAmount - 1n : 0n;
            }
          }
          const recPrice = big(rec.price);
          display = {
            inverted: true,
            market: { base: canonQuote, quote: canonBase },
            side: dSide,
            amount: dAmount.toString(),
            filled: dFilled.toString(),
            price: recPrice > 0n ? invertedPriceAtoms(recPrice, { basePrec: bp, quotePrec: qp, viewSide: dSide }) : null,
            price_text: recPrice > 0n ? formatInvertedPrice(recPrice, { basePrec: bp, quotePrec: qp, viewSide: dSide }) : null,
          };
        }
        orders.push({
          order: rec.id, market: rec.market, side: rec.side, price: rec.price, at: rec.at, amount: rec.base_amount,
          filled: canonFilled.toString(),
          holds: pr.holds.toString(), sell: rec.sell, state, settled: pr.final,
          take_back_from: rec.expiry,
          take_back_from_text: isTimeLock(rec.expiry) ? new Date(rec.expiry * 1000).toISOString().slice(0, 16).replace('T', ' ') + ' UTC' : 'block ' + rec.expiry,
          can_take_back: canTakeBack,
          withdrawn_txid: rec.withdrawn_txid || null,
          fills: pr.fills,
          note: rec.post_error || (canTakeBack ? 'its time has run out' : null),
          display,
        });
      }
      const trades = [];
      for (const t of st.trades.filter((x) => x.origin === ctx.origin)) {
        const fills = [];
        for (const f of t.fills) {
          const recs = (await pairFills(t.market.base, t.market.quote)).filter((x) => x.txid === f.txid);
          const last = recs[recs.length - 1];
          fills.push({ ...f, state: last && last.state === 'final' ? 'settled' : 'sent' });
        }
        if (typeof t.display_inverted !== 'boolean') {
          await Promise.all([meta.precision(t.market.base), meta.precision(t.market.quote)]);
        }
        const tradeInverted = typeof t.display_inverted === 'boolean'
          ? t.display_inverted
          : naturalInverted(t.market.base, t.market.quote, meta);
        trades.push({ trade: t.trade, at: t.at, market: t.market, side: t.side, type: t.type, kind: t.kind, order: t.order,
          state: fills.length && fills.every((f) => f.state === 'settled') ? 'settled' : 'sent', fills,
          display: {
            inverted: tradeInverted,
            market: tradeInverted ? { base: t.market.quote, quote: t.market.base } : { base: t.market.base, quote: t.market.quote },
            side: tradeInverted ? (t.side === 'buy' ? 'sell' : 'buy') : t.side,
          } });
      }
      return { orders, trades };
    },

    async cancelOrder(params, ctx, approver) {
      const st = load();
      const rec = st.orders.find((o) => o.id === (params && params.order) && o.origin === ctx.origin);
      if (!rec) throw new Error('no such order of this site');
      if (rec.withdrawn_txid) throw new Error('this order was taken back already');
      if (!rec.txid || rec.vout == null) throw new Error('this order is still being placed');
      const tip = await chainTip();
      const lock = lockState(rec.expiry, tip);
      if (!lock.open) {
        const when = isTimeLock(rec.expiry)
          ? new Date(rec.expiry * 1000).toISOString().slice(0, 16).replace('T', ' ') + ' UTC'
          : 'block ' + rec.expiry;
        throw new Error('this order can be taken back from ' + when + '; until then it stays on the book for anyone to fill at your price');
      }
      let fills = [];
      try { fills = await pairFills(rec.sell, rec.want); } catch {}
      const pr = orderProgress(rec, fills);
      let utxoTxid = null, utxoVout = null, txo = null;
      if (pr.restsAt && pr.holds > 0n) {
        const [t, v] = pr.restsAt.split(':');
        const found = await core.ncall('gettxout', [t, Number(v), true]);
        if (found) { utxoTxid = t; utxoVout = Number(v); txo = found; }
      }
      if (!txo && rec.spk) {
        try {
          const scan = await core.ncall('scantxoutset', ['start', ['raw(' + String(rec.spk).toLowerCase() + ')']]);
          const unspents = (scan && Array.isArray(scan.unspents) ? scan.unspents : [])
            .filter((u) => u && u.txid && u.vout != null && String(u.asset || '').toLowerCase() === String(rec.sell).toLowerCase() && u.amount != null);
          if (unspents.length > 0) {
            unspents.sort((a, b) => {
              const aa = amountToAtoms(a.amount), bb = amountToAtoms(b.amount);
              return bb > aa ? 1 : (bb < aa ? -1 : 0);
            });
            const best = unspents[0];
            const found = await core.ncall('gettxout', [best.txid, Number(best.vout), true]);
            if (found) { utxoTxid = best.txid; utxoVout = Number(best.vout); txo = found; }
          }
        } catch {}
      }
      if (!txo) throw new Error('nothing is left of this order to take back');
      const outpointRef = `${utxoTxid}:${utxoVout}`;
      const spkHex = txo.scriptPubKey && txo.scriptPubKey.hex;
      if (!spkHex || spkHex.toLowerCase() !== String(rec.spk || '').toLowerCase()) {
        throw new Error('the output at ' + outpointRef + ' does not match the order\'s covenant script');
      }
      if (!txo.asset || String(txo.asset).toLowerCase() !== String(rec.sell).toLowerCase() || txo.value == null) {
        throw new Error('the output at ' + outpointRef + ' does not hold the order\'s asset in the clear');
      }
      const lockedAtoms = amountToAtoms(txo.value);
      if (lockedAtoms <= 0n) throw new Error('nothing is left of this order to take back');
      const fee = await feeIn(rec.sell, FUND_VSIZE);
      if (lockedAtoms <= fee) throw new Error('what is left of this order is worth less than the fee to take it back');
      await meta.precision(rec.sell);
      const refundPriv = keyOf('refund', rec.id);
      const makerX = hex(schnorr.getPublicKey(refundPriv));
      if (makerX !== String(rec.maker_x || '').toLowerCase()) {
        throw new Error('maker.seed does not match the refund key of order ' + rec.id);
      }
      const order = {
        assetA: rev(rec.sell), assetB: rev(rec.want),
        rateNum: big(rec.rate_num), rateDen: big(rec.rate_den), minLot: big(rec.min_lot),
        expiryLocktime: rec.expiry, makerProg: rec.maker_prog, makerVer: 1, makerX,
      };
      deriveTaptreeForSpk(order, spkHex, false);
      let destSpkHex = isHex64(rec.maker_prog) ? '5120' + rec.maker_prog : null;
      if (!destSpkHex) {
        const addr = rec.credit_address || await core.wcall('getnewaddress', ['sequentia-connect refund', 'bech32m']);
        const info = await core.wcall('getaddressinfo', [addr]);
        destSpkHex = info && info.scriptPubKey;
      }
      if (!destSpkHex) throw new Error('the Core wallet gave no destination script for the refund');
      if (approver) {
        const ok = await approver.ask({
          title: 'A site asks to take back an expired order',
          origin: ctx.origin,
          lines: [
            `Take back ${meta.fmt(rec.sell, lockedAtoms)} ${meta.ticker(rec.sell)} from order ${rec.id}`,
            `  You get back: ${meta.fmt(rec.sell, lockedAtoms - fee)} ${meta.ticker(rec.sell)}`,
            `  Fee:          ${meta.fmt(rec.sell, fee)} ${meta.ticker(rec.sell)}`,
          ],
        });
        if (!ok) throw new Rejected();
      }
      const genesisHex = await core.ncall('getblockhash', [0]);
      const built = buildRefundTx({
        order, txid: utxoTxid, vout: utxoVout, lockedAtoms, feeAtoms: fee,
        destSpkHex, genesisHex, refundPriv, spkHex,
      });
      const refundTxid = await core.ncall('sendrawtransaction', [built.rawHex]);
      const s2 = load();
      const r2 = s2.orders.find((o) => o.id === rec.id);
      if (r2) Object.assign(r2, { withdrawn_txid: refundTxid, withdrawn_at: Date.now() });
      save(s2);
      try { seqob.setSeqobBase(relay); await seqob.signAndCancel(rec.offer_id, keyOf('offer', rec.id)); } catch {}
      log(`took back order ${rec.id} at ${utxoTxid}:${utxoVout} -> ${refundTxid}`);
      return { order: rec.id, txid: refundTxid };
    },
  };
}
