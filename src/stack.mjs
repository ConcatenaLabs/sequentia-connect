// The provider protocol's methods, answered from a person's own stack: a Sequentia
// Core wallet, a Lightning node (SeqLN or CLN), a leaf wallet (`arca`) and, for BTC on
// its own chain, a Bitcoin Core wallet. Each part is optional; a method whose part is
// not configured is not listed in getCapabilities, and refused if called.
//
// Silent methods answer at once. Every method that signs, pays or places something asks
// the owner in the terminal first (approve.mjs) and does nothing on any answer but yes.
import fs from 'node:fs';
import path from 'node:path';
import { secp256k1, btc } from '../vendor/btc.js';
import { hexToBytes, bytesToHex } from '../vendor/covenant.js';
import { amountToAtoms } from './rpc.mjs';
import { market as makeMarket } from './market.mjs';
import { Rejected, cleanTerminalText } from './approve.mjs';
import { PROVIDER } from './server.mjs';
import { ORDER_FEATURES } from '../vendor/market-plan.js';
import { createSeqdexProvider } from './seqdex-provider.mjs';
import { signPsetWithCore, validateBase64Pset } from './pset.mjs';

const SILENT_NO_SESSION = new Set(['getCapabilities', 'getNetwork', 'getWalletMode', 'getAccounts', 'connect']);
const notConnected = () => Object.assign(new Error('this site is not connected; call connect first'), { code: 'no_session' });
const isHex64 = (s) => typeof s === 'string' && /^[0-9a-f]{64}$/.test(s);
const SEQ_LN_CURRENCIES = new Set(['sqt', 'tsqt', 'sqrt']);
const BTC_LN_CURRENCIES = new Set(['bc', 'tb', 'tbs', 'bcrt']);
const SIGN_MESSAGE_MAX = 1000;
const SIGN_MESSAGE_FORBIDDEN = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\p{Cc}\p{Cf}\p{Cs}]/u;
const MAX_RAW_TX_HEX_LEN = 1024 * 1024;

export function validateSignMessage(raw) {
  if (typeof raw !== 'string' || !raw.trim() || raw.length > SIGN_MESSAGE_MAX || SIGN_MESSAGE_FORBIDDEN.test(raw)) {
    throw new Error('message must be one line of text of at most 1000 characters');
  }
  return raw;
}

function p2pkhNetworkFor(address, networkName) {
  const a = String(address || '').toLowerCase();
  if (a.startsWith('bc1')) return { ...btc.NETWORK, pubKeyHash: 0 };
  if (a.startsWith('tb1') || a.startsWith('bcrt1')) return { ...btc.TEST_NETWORK, pubKeyHash: 111 };
  if (a.startsWith('ert1')) return { ...btc.TEST_NETWORK, pubKeyHash: 235 };
  if (a.startsWith('ex1')) return { ...btc.NETWORK, pubKeyHash: 57 };
  if (a.startsWith('tex1')) return { ...btc.TEST_NETWORK, pubKeyHash: 36 };
  if (networkName === 'main' || networkName === 'sequentia') return { ...btc.NETWORK, pubKeyHash: 0 };
  if (networkName === 'liquidv1') return { ...btc.NETWORK, pubKeyHash: 57 };
  if (networkName === 'liquidtestnet') return { ...btc.TEST_NETWORK, pubKeyHash: 36 };
  if (networkName === 'elementsregtest') return { ...btc.TEST_NETWORK, pubKeyHash: 235 };
  return { ...btc.TEST_NETWORK, pubKeyHash: 111 };
}

function validateRawTxHex(raw) {
  if (typeof raw !== 'string') throw new Error('hex must be a valid raw transaction hex string');
  const hex = raw.trim();
  if (!hex || hex.length < 20 || hex.length > MAX_RAW_TX_HEX_LEN || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    throw new Error('hex must be a valid raw transaction hex string');
  }
  return hex.toLowerCase();
}

function isCompressedPubkey(s) {
  if (typeof s !== 'string' || !/^0[23][0-9a-f]{64}$/.test(s)) return false;
  try { return secp256k1.utils.isValidPublicKey(hexToBytes(s), true); }
  catch { return false; }
}

function shortKey(hex) {
  return typeof hex === 'string' && hex.length > 20 ? `${hex.slice(0, 12)}…${hex.slice(-8)}` : String(hex || 'unknown');
}

function codedError(code, message) {
  return Object.assign(new Error(message), { code });
}

function parseCompressedPubkey(raw, name, { optional = false } = {}) {
  if (optional && raw == null) return null;
  if (typeof raw !== 'string') {
    throw codedError('INVALID_PARAMS', `${name} must be a valid 66-hex-character compressed secp256k1 public key (02 or 03 prefix)`);
  }
  const normalized = raw.toLowerCase();
  if (!isCompressedPubkey(normalized)) {
    throw codedError('INVALID_PARAMS', `${name} must be a valid 66-hex-character compressed secp256k1 public key (02 or 03 prefix)`);
  }
  return normalized;
}

function delegationSnapshot(entry) {
  const rec = entry && entry.record && typeof entry.record === 'object' ? entry.record : null;
  return {
    controller: entry && typeof entry.controller === 'string' ? entry.controller : null,
    delegated: Boolean(entry && entry.delegated === true),
    signer: entry && entry.delegated === true && typeof entry.signer === 'string' ? entry.signer : null,
    recordTxid: rec && typeof rec.txid === 'string' ? rec.txid : null,
    recordVout: rec && rec.vout != null ? Number(rec.vout) : null,
    confirmed: rec ? rec.confirmed !== false : null,
    changing: rec ? rec.changing === true : false,
  };
}

function sameSnapshot(a, b) {
  return a.controller === b.controller
    && a.delegated === b.delegated
    && a.signer === b.signer
    && a.recordTxid === b.recordTxid
    && a.recordVout === b.recordVout
    && a.confirmed === b.confirmed
    && a.changing === b.changing;
}

function builtFeeAtoms(built) {
  let total = 0n;
  let seen = false;
  for (const tx of built.transactions) {
    if (tx.fee != null) { total += amountToAtoms(tx.fee); seen = true; }
  }
  if (seen) return total;
  return built.result && built.result.fee != null ? amountToAtoms(built.result.fee) : null;
}

function findAuthSummary(built) {
  const res = built.result || {};
  const txs = built.transactions;
  const authTx = (typeof res.authorization_txid === 'string' && txs.find((t) => t.txid === res.authorization_txid))
    || (txs.length > 1 ? txs[0] : null);
  if (!authTx) return null;
  let amountAtoms = res.authorization_amount != null ? amountToAtoms(res.authorization_amount) : null;
  if (amountAtoms == null && Array.isArray(authTx.outputs)) {
    const laterInputs = new Set();
    for (const t of txs) {
      if (t === authTx || !Array.isArray(t.inputs)) continue;
      for (const inp of t.inputs) {
        if (inp && inp.txid === authTx.txid && inp.vout != null) laterInputs.add(Number(inp.vout));
      }
    }
    const spentOut = authTx.outputs.find((o) => o && o.amount != null && laterInputs.has(Number(o.n)));
    const fallbackOut = authTx.outputs.find((o) => o && o.amount != null && o.kind === 'address' && !o.change);
    const chosen = spentOut || fallbackOut;
    if (chosen) amountAtoms = amountToAtoms(chosen.amount);
  }
  const feeAtoms = res.authorization_fee != null
    ? amountToAtoms(res.authorization_fee)
    : (authTx.fee != null ? amountToAtoms(authTx.fee) : null);
  return { amountAtoms, feeAtoms };
}

function findDelegationOutputAtoms(built) {
  const res = built.result || {};
  if (res.record_amount != null) return amountToAtoms(res.record_amount);
  for (const tx of built.transactions) {
    if (!Array.isArray(tx.outputs)) continue;
    const out = tx.outputs.find((o) => o && o.kind === 'delegation' && o.amount != null);
    if (out) return amountToAtoms(out.amount);
  }
  return null;
}

function findLeaveReturn(built) {
  const res = built.result || {};
  let amountAtoms = res.amount != null ? amountToAtoms(res.amount) : null;
  let destination = typeof res.destination === 'string' && res.destination ? res.destination : null;
  for (const tx of built.transactions) {
    if (!Array.isArray(tx.outputs)) continue;
    const out = tx.outputs.find((o) => o && o.kind === 'address' && o.amount != null);
    if (out) {
      if (amountAtoms == null) amountAtoms = amountToAtoms(out.amount);
      if (!destination && typeof out.address === 'string' && out.address) destination = out.address;
      break;
    }
  }
  return { amountAtoms, destination };
}

function intAtoms(v) {
  if (v == null) return 0n;
  if (typeof v === 'bigint') return v;
  const s = String(v).trim();
  if (!/^\d+$/.test(s)) throw new Error('expected a whole number of atoms');
  return BigInt(s);
}

function formatAtoms8(atoms) {
  const a = BigInt(atoms);
  const neg = a < 0n;
  const x = neg ? -a : a;
  const i = x / 100000000n;
  const f = (x % 100000000n).toString().padStart(8, '0').replace(/0+$/, '');
  return (neg ? '-' : '') + i.toString() + (f ? '.' + f : '');
}

function selectDelegationRow(rows) {
  const list = Array.isArray(rows) ? rows.filter((r) => r && typeof r === 'object') : [];
  if (!list.length) return null;
  const active = list.filter((r) => r.delegated === true || (r.record && typeof r.record === 'object'));
  const pool = active.length ? active : list;
  let best = pool[0];
  let bestWeight = intAtoms(best.weight);
  for (let i = 1; i < pool.length; i++) {
    const w = intAtoms(pool[i].weight);
    if (w > bestWeight) { best = pool[i]; bestWeight = w; }
  }
  return best;
}

function amountMapToAtoms(obj) {
  const out = {};
  if (!obj || typeof obj !== 'object') return out;
  for (const [asset, val] of Object.entries(obj)) {
    if (val != null) out[asset] = amountToAtoms(val).toString();
  }
  return out;
}

function parseCallerAsset(raw) {
  if (raw == null || raw === '') return null;
  if (typeof raw !== 'string' || (raw !== 'BTC' && !isHex64(raw))) {
    throw new Error("asset must be 'BTC' or a 64-hex asset id");
  }
  return raw;
}

function bolt11PrefixChain(bolt11) {
  const m = /^ln(tsqt|sqrt|sqt|bcrt|tbs|bc|tb)(?:\d+[munp]?)?1/i.exec(bolt11);
  if (!m) return null;
  return SEQ_LN_CURRENCIES.has(m[1].toLowerCase()) ? 'sequentia' : 'bitcoin';
}

// Asset names and precisions for the approval's words, from the registry the
// configuration names (the testnet's /registry/index.minimal.json) and the node's labels.
export function assetMeta({ registry, core } = {}) {
  let idx = {};
  let at = 0;
  let inflight = null;
  const labels = {};
  let labelsLoaded = false;
  async function loadLabels() {
    if (!core || labelsLoaded) return;
    try {
      const l = await core.ncall('dumpassetlabels');
      for (const [k, v] of Object.entries(l || {})) labels[String(v).toLowerCase()] = k;
      labelsLoaded = true;
    } catch {}
  }
  async function refresh() {
    await loadLabels();
    if (!registry || (at > 0 && Date.now() - at < 300_000)) return;
    if (!inflight) {
      inflight = (async () => {
        try {
          const r = await fetch(registry);
          if (r.ok) { idx = await r.json(); at = Date.now(); }
        } catch {}
        finally { inflight = null; }
      })();
    }
    await inflight;
  }
  const validPrec = (v) => Number.isInteger(v) && v >= 0 && v <= 18;
  const ready = refresh();
  const meta = {
    ready,
    name: (h) => {
      if (h === 'BTC') return 'BTC';
      const key = String(h || '');
      const raw = (idx[key] && idx[key][1]) || labels[key] || '';
      return cleanTerminalText(raw).trim().slice(0, 32);
    },
    ticker: (h) => {
      const key = String(h || '');
      const safe = meta.name(key);
      return safe || (isHex64(key) ? key.slice(0, 8) + '…' : cleanTerminalText(key).trim() || 'unknown');
    },
    precision: async (h) => { await refresh(); return h === 'BTC' ? 8 : (idx[h] && validPrec(idx[h][3]) ? idx[h][3] : 8); },
    precisionSync: (h) => (h === 'BTC' ? 8 : (idx[h] && validPrec(idx[h][3]) ? idx[h][3] : 8)),
    fmt: (h, atoms) => {
      const p = meta.precisionSync(h);
      const a = BigInt(atoms);
      if (p === 0) return a.toString();
      const u = 10n ** BigInt(p);
      const i = a / u, f = (a % u).toString().padStart(p, '0').replace(/0+$/, '');
      return i.toString() + (f ? '.' + f : '');
    },
  };
  return meta;
}

export function makeStack({ cfg, core, bitcoin, lightning, leaves, seqdex, approver, datadir, version, log = () => {} }) {
  const meta = assetMeta({ registry: cfg.registry, core });
  const dex = createSeqdexProvider({ backend: seqdex, approver, meta, notConnected });
  const mkt = core && cfg.relay && cfg.seqobCli ? makeMarket({ core, relay: cfg.relay.replace(/\/+$/, ''), seqobCli: cfg.seqobCli, datadir, meta, log }) : null;
  const stateFile = path.join(datadir, 'state.json');
  const state = (() => { try { return JSON.parse(fs.readFileSync(stateFile, 'utf8')); } catch { return {}; } })();
  const saveState = () => fs.writeFileSync(stateFile, JSON.stringify(state, null, 2), { mode: 0o600 });
  let network = null;
  const mode = cfg.mode === 'developer' ? 'developer' : 'user';

  async function chainInfo({ fresh = false } = {}) {
    if (network && !fresh) return network;
    if (core) {
      const ci = await core.ncall('getblockchaininfo');
      const net = { network: ci.chain === 'test' ? 'sequentia-testnet' : ci.chain, genesis: await core.ncall('getblockhash', [0]) };
      network = net;
      return net;
    } else if (leaves) {
      const i = await leaves.call(['info']);
      const net = { network: i.chain === 'test' ? 'sequentia-testnet' : i.chain, genesis: i.genesis_hash || (i.wallet && i.wallet.genesis_hash) || null };
      network = net;
      return net;
    }
    const net = { network: 'unknown', genesis: null };
    network = net;
    return net;
  }

  async function coreVersionInfo() {
    if (!core) return null;
    try {
      const ni = await core.ncall('getnetworkinfo');
      if (!ni || typeof ni !== 'object') return null;
      const version = Number.isInteger(ni.version) && ni.version > 0 ? ni.version : null;
      // Strip user-agent comments (e.g. -uacomment=emissio-<code>) so pre-session
      // getNetwork() exposes client identity/version without leaking operator tags.
      const rawSubver = typeof ni.subversion === 'string' ? ni.subversion : null;
      const subversion = rawSubver ? rawSubver.replace(/\([^)]*\)/g, '') : null;
      if (version === null && subversion === null) return null;
      return { version, subversion };
    } catch {
      return null;
    }
  }

  // The account a site sees: one Sequentia address of the Core wallet, kept, unblinded
  // (transparent by default), and the BTC address of the Bitcoin wallet when there is one.
  async function accountOf() {
    const n = await chainInfo();
    if (!state.address && core) {
      const a = await core.wcall('getnewaddress', ['sequentia-connect', 'bech32']);
      const info = await core.wcall('getaddressinfo', [a]);
      state.address = info.unconfidential || a;
      saveState();
    }
    if (!state.address && leaves) { state.address = (await leaves.call(['address'])).address; saveState(); }
    if (!state.btcAddress && bitcoin) { state.btcAddress = await bitcoin.wcall('getnewaddress', ['sequentia-connect', 'bech32']); saveState(); }
    return { network: n.network, address: state.address, btcAddress: state.btcAddress || null, openampAid: null };
  }

  const methods = ['getCapabilities', 'getNetwork', 'getWalletMode', 'connect', 'getAccounts', 'getBalances', 'getAddress'];
  if (core) methods.push('signMessage', 'getUtxos', 'signPset', 'getStakerPublicKey', 'getDelegationState', 'delegateToPool', 'undelegatePool', 'claimPoolRewards');
  if (core || bitcoin) methods.push('broadcast');
  if (mkt) methods.push('placeOrder', 'getOrders', 'cancelOrder');
  if (lightning.length) methods.push('lnChannels', 'createInvoice', 'payInvoice');
  if (leaves) methods.push('getLeafBalances', 'getLeafAddress', 'requestLeafReceive');
  methods.push(...dex.methods);

  async function nativeAssetLabel() {
    const ci = await chainInfo().catch(() => ({ network: null }));
    if (ci.network === 'sequentia-testnet') return 'tSEQ';
    if (ci.network === 'sequentia') return 'SEQ';
    return 'bitcoin';
  }

  async function nativeTicker() {
    const label = await nativeAssetLabel();
    return label === 'tSEQ' ? 'tSEQ' : 'SEQ';
  }

  async function readLiquidTseqAtoms() {
    const [bals, labels, nativeLabel] = await Promise.all([
      core.wcall('getbalances'),
      core.ncall('dumpassetlabels').catch(() => ({})),
      nativeAssetLabel(),
    ]);
    const mine = (bals && bals.mine) || {};
    const keys = [nativeLabel];
    if (labels && typeof labels[nativeLabel] === 'string') {
      const hex = labels[nativeLabel].toLowerCase();
      if (isHex64(hex)) keys.push(hex);
    }
    const pick = (bucket) => {
      if (bucket == null) return 0n;
      if (typeof bucket === 'number' || typeof bucket === 'string') return amountToAtoms(bucket);
      if (typeof bucket !== 'object') return 0n;
      for (const k of keys) {
        if (bucket[k] != null) return amountToAtoms(bucket[k]);
      }
      return 0n;
    };
    return (pick(mine.trusted) + pick(mine.untrusted_pending)).toString();
  }

  const PROVIDER_ERROR_CODES = new Set([
    'INVALID_PARAMS', 'SELF_DELEGATION', 'ALREADY_DELEGATED', 'NOT_DELEGATED',
    'PENDING_DELEGATION', 'STAKING_STATE_CHANGED', 'STAKING_BUSY', 'STAKING_UNAVAILABLE',
    'rejected', 'no_session',
  ]);

  function mapStakingRpcError(err, op) {
    if (err instanceof Rejected || (err && PROVIDER_ERROR_CODES.has(err.code))) return err;
    const raw = String((err && err.message) || err || '');
    const code = err && err.code;
    log(`staking ${op} failed: ${raw}`);
    const partialMatch = raw.match(/(\d+)\s+of\s+(\d+)\s+transactions\s+were\s+sent/i);
    if (partialMatch) {
      return codedError(
        'STAKING_STATE_CHANGED',
        `${partialMatch[1]} of ${partialMatch[2]} staking transactions were already broadcast before a later transaction was refused; check delegation state before retrying`,
      );
    }
    if (code === -32601 || /method not found|con_pos|proof-of-stake.*not enabled/i.test(raw)) {
      return codedError('STAKING_UNAVAILABLE', 'staking is not available on this Sequentia Core node');
    }
    if (/more than one key|staker keys are/i.test(raw)) {
      return codedError('STAKING_UNAVAILABLE', 'multiple staking keys exist in this wallet and could not be disambiguated');
    }
    if (/locked by another pending|already held by another pending/i.test(raw)) {
      return codedError('STAKING_BUSY', 'another staking transaction is already pending in this wallet');
    }
    if (code === -13 || /wallet is locked|walletpassphrase|passphrase/i.test(raw)) {
      return codedError('STAKING_UNAVAILABLE', 'the Sequentia Core wallet is locked; unlock it and try again');
    }
    if (/already been sent and is waiting to confirm|still waiting to confirm/i.test(raw)) {
      return codedError('PENDING_DELEGATION', 'a change to this delegation is already waiting to confirm');
    }
    if (/already delegates to/i.test(raw)) {
      return codedError('ALREADY_DELEGATED', 'this wallet is already delegated to that pool');
    }
    if (/not delegating any stake|holds no delegation/i.test(raw)) {
      return codedError('NOT_DELEGATED', 'this wallet is not delegating any stake');
    }
    if (/nothing staked to lend/i.test(raw)) {
      return codedError('STAKING_UNAVAILABLE', 'this wallet has no bonded stake to delegate');
    }
    if (/insufficient funds|not enough/i.test(raw)) {
      return codedError('STAKING_UNAVAILABLE', 'insufficient liquid balance to fund the staking transaction');
    }
    if (/no pot to claim|nothing to pay|still inside coinbase maturity|minimum payout|not yet worth claiming|cannot cover its own claim fee/i.test(raw)) {
      return codedError('STAKING_UNAVAILABLE', 'no claimable pool rewards are ready right now');
    }
    if (/statement-expired|coin-spent|fee-rules|nothing was sent/i.test(raw)) {
      return codedError('STAKING_STATE_CHANGED', 'staking transaction could no longer be broadcast; nothing was sent');
    }
    return codedError('STAKING_UNAVAILABLE', `Sequentia Core could not complete ${op}`);
  }

  let stakingBusy = false;
  async function withStakingLock(fn) {
    if (stakingBusy) throw codedError('STAKING_BUSY', 'another staking request is already in progress');
    stakingBusy = true;
    try { return await fn(); }
    finally { stakingBusy = false; }
  }

  const activeBuildTxids = new Set();

  async function dropActiveBuilds() {
    if (!core || !activeBuildTxids.size) return;
    const txids = [...activeBuildTxids];
    activeBuildTxids.clear();
    await core.wcall('dropbuilt', [txids]).catch(() => {});
  }

  async function tryBuildOnly(command, rpcArgs) {
    try {
      const built = await core.wcall('buildonly', [command, rpcArgs]);
      const rawTxs = built && typeof built === 'object' && Array.isArray(built.transactions) ? built.transactions : null;
      const dropMalformed = async () => {
        if (!rawTxs) return;
        const ids = rawTxs.map((t) => (t && typeof t.txid === 'string' && t.txid ? t.txid : null)).filter(Boolean);
        if (ids.length) await core.wcall('dropbuilt', [ids]).catch(() => {});
      };
      if (!rawTxs || !rawTxs.length) {
        throw new Error(`buildonly ${command} returned an invalid build`);
      }
      const txids = [];
      const hexes = [];
      for (const tx of rawTxs) {
        if (!tx || typeof tx.txid !== 'string' || !tx.txid || typeof tx.hex !== 'string' || !tx.hex) {
          await dropMalformed();
          throw new Error(`buildonly ${command} returned an incomplete transaction`);
        }
        txids.push(tx.txid);
        hexes.push(tx.hex);
      }
      for (const id of txids) activeBuildTxids.add(id);
      return { result: built.result && typeof built.result === 'object' ? built.result : {}, transactions: rawTxs, txids, hexes };
    } catch (e) {
      if (e && (e.code === -32601 || /method not found/i.test(String(e.message || '')))) return null;
      throw e;
    }
  }

  const lnOnChain = (want) => {
    const n = lightning.find((l) => l.chain === want);
    if (!n) throw new Error(want === 'bitcoin' ? 'no Lightning node on Bitcoin is configured here' : 'no SeqLN node is configured here');
    return n;
  };
  const lnFor = (asset) => lnOnChain(!asset || asset === 'BTC' ? 'bitcoin' : 'sequentia');
  const lnAsset = (asset) => (!asset || asset === 'BTC' ? null : asset);

  const handlers = {
    getCapabilities: async () => ({ provider: PROVIDER, version, network: (await chainInfo().catch(() => ({ network: null }))).network, methods, features: [
      ...(core ? ['sequentia-core', 'sign-message', 'pset-site-built', 'pset-sighash'] : []), ...(bitcoin ? ['bitcoin-core'] : []), ...lightning.map((l) => 'lightning-' + l.chain), ...(leaves ? ['leaves'] : []),
      ...(mkt ? ORDER_FEATURES : []), ...dex.features,
    ], events: ['accountsChanged', 'disconnect', 'modeChanged'] }),
    getNetwork: async () => {
      const info = await chainInfo({ fresh: true });
      const coreInfo = await coreVersionInfo();
      return coreInfo ? { ...info, core: coreInfo } : info;
    },
    getWalletMode: async () => ({ mode }),
    getAccounts: async (p, ctx) => ({ accounts: ctx.connected ? [await accountOf()] : [] }),
    connect: async (p, ctx) => {
      const account = await accountOf();
      if (ctx.connected) return account;
      const seen = core ? 'your balances, and your staking delegation status' : 'your balances';
      const reads = [];
      if (dex.methods.includes('getFeeCreditStatus')) reads.push('fee credit balances');
      if (dex.methods.includes('getPerpAccount')) reads.push('perpetuals account for this site');
      const ok = await approver.ask({ title: 'A site asks to connect', origin: ctx.origin, lines: [
        `It will see: ${account.address}${account.btcAddress ? ' and ' + account.btcAddress : ''}, ${seen}.`,
        ...(reads.length ? [`It will also see your ${reads.join(' and ')}.`] : []),
        'It can ask for trades, staking actions and payments; each one is shown here first, and nothing is signed until you approve it.',
      ] });
      if (!ok) throw new Rejected();
      return ctx.grant(account);
    },
    getAddress: async () => ({ address: (await accountOf()).address }),

    // Every asset the Core wallet holds in the clear and in blinded coins alike, its
    // policy asset (the Sequence token) one asset among the others; BTC from the
    // Bitcoin wallet, on its own chain; Lightning balances apart, per channel.
    getBalances: async () => {
      const assets = {};
      if (core) {
        for (const u of await core.wcall('listunspent', [0])) {
          if (u.spendable === false || !isHex64(u.asset)) continue;
          assets[u.asset] = ((BigInt(assets[u.asset] || 0)) + amountToAtoms(u.amount)).toString();
        }
      }
      let btc = '0';
      if (bitcoin) { const b = await bitcoin.wcall('getbalances'); btc = (amountToAtoms(b.mine.trusted) + amountToAtoms(b.mine.untrusted_pending || 0)).toString(); }
      return { assets, btc, openamp: {} };
    },

    signMessage: async (p, ctx) => {
      const message = validateSignMessage(p && p.message);
      const account = await accountOf();
      const info = await core.wcall('getaddressinfo', [account.address]);
      if (!info || info.ismine === false) {
        throw new Error('the connected account address does not belong to this wallet');
      }
      let signingAddress = null;
      const pubHex = typeof info.pubkey === 'string' ? info.pubkey.toLowerCase() : '';
      if (isCompressedPubkey(pubHex)) {
        if (info.iswitness && info.witness_version != null && Number(info.witness_version) !== 0) {
          throw new Error('the connected account address is not a P2WPKH or P2PKH key address');
        }
        const net = p2pkhNetworkFor(account.address, account.network);
        const derived = btc.p2pkh(hexToBytes(pubHex), net);
        const pubHashHex = bytesToHex(derived.hash);
        if (info.iswitness && Number(info.witness_version) === 0 && typeof info.witness_program === 'string') {
          if (info.witness_program.toLowerCase() !== pubHashHex) {
            throw new Error('the connected account key does not match its address');
          }
        } else if (typeof info.scriptPubKey === 'string' && /^0014[0-9a-f]{40}$/i.test(info.scriptPubKey)) {
          if (info.scriptPubKey.slice(4).toLowerCase() !== pubHashHex) {
            throw new Error('the connected account key does not match its address');
          }
        } else if (typeof info.scriptPubKey === 'string' && /^76a914[0-9a-f]{40}88ac$/i.test(info.scriptPubKey)) {
          if (info.scriptPubKey.slice(6, 46).toLowerCase() !== pubHashHex) {
            throw new Error('the connected account key does not match its address');
          }
        }
        signingAddress = derived.address;
      } else if (!info.iswitness && !info.isscript && typeof info.scriptPubKey === 'string' && /^76a914[0-9a-f]{40}88ac$/i.test(info.scriptPubKey)) {
        signingAddress = info.unconfidential || info.address || account.address;
      } else {
        throw new Error('the connected account address does not have a single signing key');
      }

      const ok = await approver.ask({
        title: 'A site asks to sign a message',
        origin: ctx.origin,
        lines: [
          'This proves the wallet is yours. It moves no coins.',
          `Address: ${account.address}`,
          `Message: ${message}`,
        ],
      });
      if (!ok) throw new Rejected();

      let signature;
      try {
        signature = await core.wcall('signmessage', [signingAddress, message]);
      } catch (e) {
        const raw = String((e && e.message) || e || '');
        if ((e && e.code === -13) || /wallet is locked|walletpassphrase|passphrase/i.test(raw)) {
          throw new Error('the Sequentia Core wallet is locked; unlock it and try again');
        }
        if ((e && e.code === -4) || /private key not available|does not have the private key/i.test(raw)) {
          throw new Error('Sequentia Core could not sign with the connected address key');
        }
        throw new Error(cleanTerminalText(raw).trim() || 'Sequentia Core could not sign the message');
      }
      if (typeof signature !== 'string' || !signature.trim()) {
        throw new Error('Sequentia Core did not return a signature');
      }
      return { address: account.address, signature };
    },

    getUtxos: async (p) => {
      const rawAsset = p && p.asset != null && p.asset !== '' ? String(p.asset) : null;
      const filterAsset = rawAsset == null ? null : rawAsset.toLowerCase();
      if (filterAsset !== null && !isHex64(filterAsset)) {
        throw new Error('asset must be a 64-hex asset id');
      }
      const [rawUtxos, tipHeight] = await Promise.all([
        core.wcall('listunspent', [0]),
        core.ncall('getblockcount').catch(() => null),
      ]);
      const tip = Number.isInteger(Number(tipHeight)) && tipHeight != null ? Number(tipHeight) : null;
      const utxos = [];
      for (const u of Array.isArray(rawUtxos) ? rawUtxos : []) {
        if (!u || u.spendable === false) continue;
        const txid = typeof u.txid === 'string' ? u.txid.toLowerCase() : null;
        const vout = Number(u.vout);
        const asset = typeof u.asset === 'string' ? u.asset.toLowerCase() : null;
        const scriptPubkey = typeof u.scriptPubKey === 'string' ? u.scriptPubKey.toLowerCase() : null;
        if (!isHex64(txid) || !Number.isInteger(vout) || vout < 0 || !isHex64(asset) || !scriptPubkey || u.amount == null) continue;
        if (filterAsset && asset !== filterAsset) continue;
        const atoms = amountToAtoms(u.amount);
        if (atoms < 0n) continue;
        const confs = Number.isInteger(u.confirmations) ? u.confirmations : 0;
        const height = confs > 0 && tip != null ? Math.max(0, tip - confs + 1) : null;
        const explicit = !(u.amountcommitment || u.assetcommitment);
        utxos.push({
          txid,
          vout,
          asset,
          value: atoms.toString(),
          scriptPubkey,
          address: typeof u.address === 'string' ? u.address : null,
          height,
          explicit,
        });
      }
      return { utxos };
    },

    signPset: async (p, ctx) => {
      const account = await accountOf();
      return signPsetWithCore({
        core,
        meta,
        approver,
        origin: ctx.origin,
        params: p,
        accountAddress: account.address,
      });
    },

    broadcast: async (p) => {
      const chain = p && p.chain != null && p.chain !== '' ? String(p.chain).toLowerCase() : 'sequentia';
      if (chain !== 'sequentia' && chain !== 'bitcoin') {
        throw new Error('chain must be "sequentia" or "bitcoin"');
      }
      const hasPset = p && p.pset != null && p.pset !== '';
      const hasHex = p && p.hex != null && p.hex !== '';
      if (hasPset && hasHex) throw new Error('provide either pset or hex, not both');
      if (!hasPset && !hasHex) throw new Error('pset or hex is required');

      if (chain === 'bitcoin') {
        if (!bitcoin) throw new Error('no Bitcoin Core node is configured here');
        if (hasPset) throw new Error('bitcoin broadcast requires raw transaction hex, not a PSET');
        const hex = validateRawTxHex(p.hex);
        try {
          const txid = await bitcoin.ncall('sendrawtransaction', [hex]);
          if (typeof txid !== 'string' || !txid) throw new Error('Bitcoin Core did not return a transaction id');
          return { txid };
        } catch (e) {
          throw new Error(cleanTerminalText((e && e.message) || String(e)).trim() || 'Bitcoin Core rejected the transaction');
        }
      }

      if (!core) throw new Error('no Sequentia Core node is configured here');
      let rawHex;
      if (hasPset) {
        const pset = validateBase64Pset(p.pset);
        let finalized;
        try {
          finalized = await core.ncall('finalizepsbt', [pset, true]);
        } catch (e) {
          throw new Error(cleanTerminalText((e && e.message) || String(e)).trim() || 'Sequentia Core could not finalize the PSET');
        }
        if (!finalized || finalized.complete !== true || typeof finalized.hex !== 'string' || !finalized.hex) {
          throw new Error('the transaction is not completely signed and could not be finalized');
        }
        rawHex = validateRawTxHex(finalized.hex);
      } else {
        rawHex = validateRawTxHex(p.hex);
      }

      try {
        const txid = await core.ncall('sendrawtransaction', [rawHex]);
        if (typeof txid !== 'string' || !txid) throw new Error('Sequentia Core did not return a transaction id');
        return { txid };
      } catch (e) {
        throw new Error(cleanTerminalText((e && e.message) || String(e)).trim() || 'Sequentia Core rejected the transaction');
      }
    },

    placeOrder: (p, ctx) => mkt.placeOrder(p, ctx, approver),
    getOrders: (p, ctx) => mkt.getOrders(ctx),
    cancelOrder: (p, ctx) => mkt.cancelOrder(p, ctx, approver),

    getStakerPublicKey: async () => {
      try {
        const rawRows = await core.wcall('listdelegations');
        const entry = selectDelegationRow(rawRows);
        const pubkey = entry && isCompressedPubkey(entry.controller) ? entry.controller : null;
        return { staker_pubkey: pubkey };
      } catch (e) {
        throw mapStakingRpcError(e, 'getStakerPublicKey');
      }
    },

    getDelegationState: async () => {
      let rawRows, liquidTseqAtoms;
      try {
        [rawRows, liquidTseqAtoms] = await Promise.all([
          core.wcall('listdelegations'),
          readLiquidTseqAtoms(),
        ]);
      } catch (e) {
        throw mapStakingRpcError(e, 'getDelegationState');
      }
      const entry = selectDelegationRow(rawRows);
      const stakerPubkey = entry && isCompressedPubkey(entry.controller) ? entry.controller : null;
      const rec = entry && entry.record && typeof entry.record === 'object' ? entry.record : null;

      let stakedWeight = 0n;
      if (entry && entry.weight != null) {
        stakedWeight = intAtoms(entry.weight);
      } else if (stakerPubkey) {
        const info = await core.ncall('getstakerinfo', [true, true]).catch(() => null);
        if (info && info[stakerPubkey] && info[stakerPubkey].weight != null) {
          stakedWeight = intAtoms(info[stakerPubkey].weight);
        }
      }

      const recordAtoms = rec && rec.amount != null ? amountToAtoms(rec.amount).toString() : '0';
      const recordTxid = rec && typeof rec.txid === 'string' ? rec.txid : null;

      let state = 'none';
      let poolSigner = null;
      let canJoin = false;
      let canMove = false;
      let canLeave = false;
      let pendingNotice = null;

      if (rec && (rec.changing === true || rec.confirmed === false)) {
        state = 'waiting';
        poolSigner = entry.delegated === true && isCompressedPubkey(entry.signer) ? entry.signer : null;
        pendingNotice = rec.changing === true
          ? 'A change to your delegation is waiting to confirm.'
          : 'Your delegation is waiting to confirm.';
      } else if (entry && entry.delegated === true) {
        state = 'in-pool';
        poolSigner = isCompressedPubkey(entry.signer) ? entry.signer : null;
        canMove = !!rec;
        canLeave = !!rec;
      } else {
        state = 'none';
        canJoin = Boolean(stakerPubkey && BigInt(liquidTseqAtoms) > 0n);
      }

      return {
        stakerPubkey,
        state,
        poolSigner,
        recordAtoms,
        recordTxid,
        stakedAtoms: stakedWeight.toString(),
        liquidTseqAtoms,
        canJoin,
        canMove,
        canLeave,
        pendingNotice,
      };
    },

    delegateToPool: async (p, ctx) => {
      const signer = parseCompressedPubkey(p && p.signer, 'signer');
      return withStakingLock(async () => {
        let rawRows;
        try { rawRows = await core.wcall('listdelegations'); }
        catch (e) { throw mapStakingRpcError(e, 'delegateToPool'); }
        const rows = Array.isArray(rawRows) ? rawRows.filter((r) => r && typeof r === 'object') : [];
        const entry = selectDelegationRow(rows);
        const rec = entry && entry.record && typeof entry.record === 'object' ? entry.record : null;
        if (rec && (rec.changing === true || rec.confirmed === false)) {
          throw codedError('PENDING_DELEGATION', 'a change to this delegation is already waiting to confirm');
        }
        if (entry && entry.controller === signer) {
          throw codedError('SELF_DELEGATION', 'cannot delegate to your own staker key; use undelegatePool to stop delegating');
        }
        if (entry && entry.delegated === true && entry.signer === signer) {
          throw codedError('ALREADY_DELEGATED', 'this wallet is already delegated to that pool');
        }
        if (entry && entry.delegated === true && !rec) {
          throw codedError('STAKING_UNAVAILABLE', 'this wallet does not hold the delegation record needed to move this delegation');
        }
        const beforeSnap = delegationSnapshot(entry);
        const action = entry && entry.delegated === true ? 'move' : 'join';
        const previousSigner = action === 'move' && isCompressedPubkey(entry.signer) ? entry.signer : null;
        const controller = entry && isCompressedPubkey(entry.controller) ? entry.controller : null;
        const rpcArgs = controller ? [signer, null, controller] : [signer];
        let built;
        try { built = await tryBuildOnly('delegatestake', rpcArgs); }
        catch (e) { throw mapStakingRpcError(e, 'delegateToPool'); }

        let sent = false;
        let res;
        try {
          const tk = await nativeTicker();
          const shownController = controller || (built && isCompressedPubkey(built.result.controller) ? built.result.controller : null);
          const stakedWeight = built && built.result.delegated_weight != null
            ? intAtoms(built.result.delegated_weight)
            : (entry && entry.weight != null ? intAtoms(entry.weight) : 0n);

          const lines = action === 'move'
            ? [
              'Action: Move delegation to a new pool',
              ...(shownController ? [`Staker key: ${shortKey(shownController)}`] : []),
              `Current pool signer: ${previousSigner || 'unknown'}`,
              `Target pool signer: ${signer}`,
              ...(stakedWeight > 0n ? [`Staked weight: ${formatAtoms8(stakedWeight)} ${tk}`] : []),
            ]
            : [
              'Action: Join pool (create delegation record)',
              ...(shownController ? [`Staker key: ${shortKey(shownController)}`] : []),
              `Target pool signer: ${signer}`,
              ...(stakedWeight > 0n ? [`Staked weight: ${formatAtoms8(stakedWeight)} ${tk}`] : []),
            ];

          if (built) {
            const recordAtoms = findDelegationOutputAtoms(built);
            const feeAtoms = builtFeeAtoms(built);
            const auth = findAuthSummary(built);
            if (recordAtoms != null) {
              lines.push(action === 'move'
                ? `New delegation record (after fee): ${formatAtoms8(recordAtoms)} ${tk}`
                : `Delegation record: ${formatAtoms8(recordAtoms)} ${tk} (returned on leave, less fee)`);
            }
            if (auth) {
              const parts = [];
              if (auth.amountAtoms != null) parts.push(`${formatAtoms8(auth.amountAtoms)} ${tk}`);
              if (auth.feeAtoms != null) parts.push(`fee: ${formatAtoms8(auth.feeAtoms)} ${tk}`);
              if (parts.length) lines.push(`Authorization payment (to your own staker key): ${parts.join(' (')}${parts.length > 1 ? ')' : ''}`);
            }
            if (feeAtoms != null) {
              if (built.transactions.length > 1) {
                lines.push(`Total network fees (${built.transactions.length} txs): ${formatAtoms8(feeAtoms)} ${tk}`);
              } else if (action === 'move') {
                lines.push(`Network fee (paid from record): ${formatAtoms8(feeAtoms)} ${tk}`);
              } else {
                lines.push(`Network fee: ${formatAtoms8(feeAtoms)} ${tk}`);
              }
            }
            if (typeof built.result.note === 'string' && built.result.note.trim()) {
              lines.push(`Note: ${built.result.note.trim()}`);
            }
          }

          if (action === 'move') {
            lines.push('Moving spends your existing delegation record; any unclaimed proportional pot share in the previous pool is forfeited on move.');
            lines.push('Your staked coins do not move and the pool can never spend them.');
          } else {
            lines.push('Your staked coins do not move and the pool can never spend them; you can leave at any time.');
          }

          const ok = await approver.ask({
            title: action === 'move' ? 'A site asks to move your stake delegation' : 'A site asks to delegate your stake to a pool',
            origin: ctx.origin,
            lines,
          });
          if (!ok) throw new Rejected();

          let afterRows;
          try { afterRows = await core.wcall('listdelegations'); }
          catch (e) { throw mapStakingRpcError(e, 'delegateToPool'); }
          const afterSnap = delegationSnapshot(selectDelegationRow(afterRows));
          if (!sameSnapshot(beforeSnap, afterSnap)) {
            throw codedError('STAKING_STATE_CHANGED', 'delegation state changed while waiting for approval; nothing was sent');
          }

          try {
            if (built) {
              await core.wcall('sendbuilt', [built.hexes]);
              sent = true;
              for (const id of built.txids) activeBuildTxids.delete(id);
              res = built.result;
            } else {
              res = await core.wcall('delegatestake', rpcArgs);
            }
          } catch (e) {
            throw mapStakingRpcError(e, 'delegateToPool');
          }
        } finally {
          if (built && !sent) {
            for (const id of built.txids) activeBuildTxids.delete(id);
            await core.wcall('dropbuilt', [built.txids]).catch(() => {});
          }
        }

        const txid = (res && typeof res.txid === 'string' && res.txid)
          || (built ? built.txids[built.txids.length - 1] : null);
        if (!txid) throw codedError('STAKING_UNAVAILABLE', 'Sequentia Core did not return a delegation transaction id');
        const finalAction = res && res.previous_signer ? 'move' : action;
        const out = { txid, action: finalAction, poolSigner: signer };
        if (res && typeof res.authorization_txid === 'string' && res.authorization_txid) out.authorization_txid = res.authorization_txid;
        if (res && res.record_amount != null) out.record_amount = res.record_amount;
        if (res && res.delegated_weight != null) out.delegated_weight = res.delegated_weight;
        if (res && typeof res.note === 'string' && res.note) out.note = res.note;
        return out;
      });
    },

    undelegatePool: async (p, ctx) => withStakingLock(async () => {
      let rawRows;
      try { rawRows = await core.wcall('listdelegations'); }
      catch (e) { throw mapStakingRpcError(e, 'undelegatePool'); }
      const rows = Array.isArray(rawRows) ? rawRows.filter((r) => r && typeof r === 'object') : [];
      const entry = selectDelegationRow(rows);
      const rec = entry && entry.record && typeof entry.record === 'object' ? entry.record : null;
      if (!entry || (!entry.delegated && !rec)) {
        throw codedError('NOT_DELEGATED', 'this wallet is not delegating any stake');
      }
      if (rec && rec.changing === true) {
        throw codedError('PENDING_DELEGATION', 'a change to this delegation is already waiting to confirm');
      }
      if (rec && rec.confirmed === false) {
        throw codedError('PENDING_DELEGATION', 'the delegation is still waiting to confirm; wait until it confirms before leaving');
      }
      if (!rec) {
        throw codedError('STAKING_UNAVAILABLE', 'this wallet does not hold the delegation record to reclaim');
      }
      if (!isCompressedPubkey(entry.controller)) {
        throw codedError('STAKING_UNAVAILABLE', 'delegation entry has no valid controller public key');
      }
      const beforeSnap = delegationSnapshot(entry);
      const rpcArgs = [entry.controller];
      let built;
      try { built = await tryBuildOnly('undelegatestake', rpcArgs); }
      catch (e) { throw mapStakingRpcError(e, 'undelegatePool'); }

      let sent = false;
      let res;
      try {
        const currentPool = entry.delegated === true && isCompressedPubkey(entry.signer) ? entry.signer : null;
        const tk = await nativeTicker();
        const lines = [
          'Action: Leave pool (reclaim delegation record)',
          `Staker key: ${shortKey(entry.controller)}`,
          `Current pool signer: ${currentPool || 'unknown'}`,
        ];

        if (built) {
          const { amountAtoms, destination } = findLeaveReturn(built);
          const feeAtoms = builtFeeAtoms(built);
          if (amountAtoms != null) {
            lines.push(`Returned to wallet: ${formatAtoms8(amountAtoms)} ${tk}${destination ? ` (${destination})` : ''}`);
          }
          if (feeAtoms != null) {
            lines.push(`Network fee (paid from record): ${formatAtoms8(feeAtoms)} ${tk}`);
          }
        } else if (rec.amount != null) {
          lines.push(`Record value returned (minus fee): ${formatAtoms8(amountToAtoms(rec.amount))} ${tk}`);
        }

        lines.push('Warning: Leaving forfeits any unclaimed proportional share of the pool\'s pending reward pot. Claim rewards first if eligible.');
        lines.push('Your staked coins are not unstaked or moved; leaving is unilateral and takes effect on confirmation.');

        const ok = await approver.ask({
          title: 'A site asks to leave your staking pool',
          origin: ctx.origin,
          lines,
        });
        if (!ok) throw new Rejected();

        let afterRows;
        try { afterRows = await core.wcall('listdelegations'); }
        catch (e) { throw mapStakingRpcError(e, 'undelegatePool'); }
        const afterSnap = delegationSnapshot(selectDelegationRow(afterRows));
        if (!sameSnapshot(beforeSnap, afterSnap)) {
          throw codedError('STAKING_STATE_CHANGED', 'delegation state changed while waiting for approval; nothing was sent');
        }

        try {
          if (built) {
            await core.wcall('sendbuilt', [built.hexes]);
            sent = true;
            for (const id of built.txids) activeBuildTxids.delete(id);
            res = built.result;
          } else {
            res = await core.wcall('undelegatestake', rpcArgs);
          }
        } catch (e) {
          throw mapStakingRpcError(e, 'undelegatePool');
        }
      } finally {
        if (built && !sent) {
          for (const id of built.txids) activeBuildTxids.delete(id);
          await core.wcall('dropbuilt', [built.txids]).catch(() => {});
        }
      }

      const txid = (res && typeof res.txid === 'string' && res.txid)
        || (built ? built.txids[0] : null);
      if (!txid) throw codedError('STAKING_UNAVAILABLE', 'Sequentia Core did not return a leave transaction id');
      return { txid, action: 'leave' };
    }),

    claimPoolRewards: async (p, ctx) => {
      const signer = parseCompressedPubkey(p && p.signer, 'signer');
      const controller = parseCompressedPubkey(p && p.controller, 'controller', { optional: true });
      const ok = await approver.ask({
        title: 'A site asks to claim staking pool rewards',
        origin: ctx.origin,
        lines: [
          `Pool signer: ${signer}`,
          controller
            ? `Delegator controller (v2 reward rounds): ${controller}`
            : 'Delegator controller: wallet default (v2 reward rounds)',
          'Sweeps eligible pool rewards and pays delegators their consensus shares; the network fee comes out of the pool pot.',
        ],
      });
      if (!ok) throw new Rejected();
      const rpcArgs = controller ? [signer, controller] : [signer];
      let res;
      try { res = await core.wcall('claimpoolrewards', rpcArgs); }
      catch (e) { throw mapStakingRpcError(e, 'claimPoolRewards'); }
      if (!res || typeof res.txid !== 'string') throw codedError('STAKING_UNAVAILABLE', 'Sequentia Core did not return a claim transaction id');
      const out = { txid: res.txid, poolSigner: signer };
      if (controller) out.controller = controller;
      if (res.rounds != null) out.rounds = Number(res.rounds);
      if (res.pot_outputs != null) out.potOutputs = Number(res.pot_outputs);
      if (res.delegators_paid != null) out.delegatorsPaid = Number(res.delegators_paid);
      if (res.paid_to_you && typeof res.paid_to_you === 'object') out.paidToYou = amountMapToAtoms(res.paid_to_you);
      if (res.distributed && typeof res.distributed === 'object') out.distributed = amountMapToAtoms(res.distributed);
      if (res.repotted && typeof res.repotted === 'object') out.repotted = amountMapToAtoms(res.repotted);
      if (res.fee != null) out.feeAtoms = amountToAtoms(res.fee).toString();
      if (res.margin != null) out.marginAtoms = amountToAtoms(res.margin).toString();
      return out;
    },

    lnChannels: async () => {
      const channels = [];
      for (const n of lightning) {
        const { channels: chs = [] } = await n.call('listpeerchannels');
        for (const c of chs) {
          const kind = n.chain === 'bitcoin' ? 'BTC' : (c.channel_asset || c.asset || null);
          const msat = (v) => (v == null ? null : (BigInt(String(v).replace(/msat$/, '')) / 1000n).toString());
          channels.push({ kind, scid: c.short_channel_id || null, state: c.state, spendable: msat(c.spendable_msat) || '0', receivable: msat(c.receivable_msat) });
        }
      }
      return { deployed: lightning.length > 0, channels };
    },
    createInvoice: async (p, ctx) => {
      const asset = parseCallerAsset(p && p.asset) || 'BTC';
      const n = lnFor(asset);
      const rawAmt = String((p && p.amount) ?? '').trim();
      if (!/^-?\d+$/.test(rawAmt)) throw new Error('the amount must be a whole number of atoms');
      const amount = BigInt(rawAmt);
      if (amount <= 0n) throw new Error('the amount must be more than zero');
      await meta.precision(asset);
      const tk = meta.ticker(asset);
      const memo = p && p.memo ? cleanTerminalText(p.memo).trim().slice(0, 120) : '';
      const ok = await approver.ask({ title: 'A site asks for an invoice to receive', origin: ctx.origin, lines: [
        `Receive ${meta.fmt(asset, amount)} ${tk} over Lightning on your ${n.chain === 'bitcoin' ? 'Bitcoin' : 'SeqLN'} node`, ...(memo ? [`Memo: ${memo}`] : []),
      ] });
      if (!ok) throw new Rejected();
      const label = 'sequentia-connect-' + Date.now() + '-' + Math.random().toString(16).slice(2, 8);
      const invAsset = lnAsset(asset);
      const r = await n.callNamed('invoice', { amount_msat: (amount * 1000n).toString(), label, description: memo || 'sequentia-connect', ...(invAsset ? { asset: invAsset } : {}) });
      return { bolt11: r.bolt11, payment_hash: r.payment_hash };
    },
    payInvoice: async (p, ctx) => {
      const bolt11 = typeof (p && p.bolt11) === 'string' ? p.bolt11.trim() : '';
      if (!/^ln[a-z0-9]+$/i.test(bolt11)) throw new Error('bolt11 must be a Lightning invoice');
      const askedAsset = parseCallerAsset(p && p.asset);
      const prefixChain = bolt11PrefixChain(bolt11);
      if (askedAsset === 'BTC' && prefixChain === 'sequentia') {
        throw new Error('invoice asset mismatch: this invoice is on Sequentia, not BTC');
      }
      if (askedAsset && askedAsset !== 'BTC' && prefixChain === 'bitcoin') {
        throw new Error(`invoice asset mismatch: this invoice is for BTC, not ${askedAsset}`);
      }
      const wantChain = prefixChain || (!askedAsset || askedAsset === 'BTC' ? 'bitcoin' : 'sequentia');
      const n = lnOnChain(wantChain);
      const d = await n.call('decode', [bolt11]);
      if (!d || d.valid === false) {
        throw new Error(cleanTerminalText((d && d.warning_network) || 'the Lightning node rejected this invoice as invalid'));
      }
      const cur = typeof d.currency === 'string' ? d.currency.toLowerCase() : null;
      if (n.chain === 'sequentia' && cur && BTC_LN_CURRENCIES.has(cur)) {
        throw new Error('invoice asset mismatch: this invoice is for BTC, not a Sequentia asset');
      }
      if (n.chain === 'bitcoin' && cur && SEQ_LN_CURRENCIES.has(cur)) {
        throw new Error('invoice asset mismatch: this invoice is on Sequentia, not BTC');
      }
      let resolvedAsset;
      if (n.chain === 'sequentia') {
        const decodedAsset = typeof d.asset === 'string' ? d.asset.toLowerCase() : null;
        if (!isHex64(decodedAsset)) throw new Error('this Sequentia invoice does not name a valid 64-hex asset id');
        if (askedAsset && askedAsset !== decodedAsset) {
          throw new Error(`invoice asset mismatch: the invoice is paid in ${decodedAsset}, not ${askedAsset}`);
        }
        resolvedAsset = decodedAsset;
      } else {
        if (d.asset != null && String(d.asset).toUpperCase() !== 'BTC') {
          throw new Error('invoice asset mismatch: this invoice names a non-BTC asset on a Bitcoin node');
        }
        if (askedAsset && askedAsset !== 'BTC') {
          throw new Error(`invoice asset mismatch: the invoice is paid in BTC, not ${askedAsset}`);
        }
        resolvedAsset = 'BTC';
      }
      const rawMsat = d.amount_msat != null ? String(d.amount_msat).replace(/msat$/, '').trim() : '';
      const amountMsat = /^\d+$/.test(rawMsat) ? BigInt(rawMsat) : null;
      if (amountMsat == null || amountMsat <= 0n) throw new Error('this invoice names no amount; this connector pays only invoices that do');
      await meta.precision(resolvedAsset);
      const tk = meta.ticker(resolvedAsset);
      const atoms = amountMsat / 1000n, subMsat = amountMsat % 1000n;
      const shownAmt = subMsat === 0n ? meta.fmt(resolvedAsset, atoms) : `${meta.fmt(resolvedAsset, atoms)} (+${subMsat} msat)`;
      const payee = cleanTerminalText(d.payee || '').trim() || 'unknown';
      const desc = cleanTerminalText(d.description || '').trim().slice(0, 120) || '(no description)';
      const payHash = cleanTerminalText(d.payment_hash || '').trim() || 'unknown';
      const ok = await approver.ask({ title: 'A site asks to pay an invoice', origin: ctx.origin, lines: [
        `Pay ${shownAmt} ${tk} over Lightning from your ${n.chain === 'bitcoin' ? 'Bitcoin' : 'SeqLN'} node`,
        `To: ${payee}`, `For: ${desc}`, `Payment hash: ${payHash}`,
      ] });
      if (!ok) throw new Rejected();
      const payAsset = lnAsset(resolvedAsset);
      const r = await n.callNamed('pay', { bolt11, ...(payAsset ? { asset: payAsset } : {}) });
      if (r.status !== 'complete') throw new Error('the payment did not complete: ' + cleanTerminalText(r.status || 'unknown'));
      return { paid: true, preimage: r.payment_preimage };
    },

    getLeafBalances: async () => {
      if (mode !== 'developer') throw new Error('leaves are a developer-mode rail: turn developer mode on in the wallet\'s Settings');
      // The mailbox first, read and every coin in it checked (it signs nothing), so a
      // coin paid out of round counts as soon as it is there.
      await leaves.call(['mailbox']).catch(() => {});
      const b = await leaves.call(['balance', '--without-bitcoin']);
      const out = {};
      for (const [asset, v] of Object.entries(b.arca || {})) {
        const states = typeof v === 'object' && v ? Object.fromEntries(Object.entries(v.states || v).filter(([k]) => k !== 'total').map(([k, x]) => [k, String(x)])) : {};
        const total = v && v.total != null ? String(v.total) : Object.values(states).reduce((s, x) => s + BigInt(x), 0n).toString();
        out[asset] = { total, states };
      }
      return { leaves: out, onchain: b.sequentia_onchain || {}, value: b.total || null };
    },
    getLeafAddress: async () => {
      if (mode !== 'developer') throw new Error('leaves are a developer-mode rail: turn developer mode on in the wallet\'s Settings');
      if (!state.leafAddress) { const a = await leaves.call(['address']); state.leafAddress = a.address; saveState(); }
      return { address: state.leafAddress };
    },
    requestLeafReceive: async (p, ctx) => {
      if (mode !== 'developer') throw new Error('leaves are a developer-mode rail: turn developer mode on in the wallet\'s Settings');
      const ok = await approver.ask({ title: 'A site asks for a leaf receive request', origin: ctx.origin, lines: ['A single-use request: a fresh key and owner nonce of your leaf wallet, and its mailbox.'] });
      if (!ok) throw new Rejected();
      const r = await leaves.call(['receive']);
      return { request: r.request || r.text || r };
    },
  };

  return {
    meta, market: mkt, methods, dropActiveBuilds,
    async handle(method, params, ctx) {
      if (dex.handles(method)) return dex.request(method, params, ctx);
      if (!methods.includes(method)) throw new Error(`this wallet does not serve ${method}`);
      if (!SILENT_NO_SESSION.has(method) && !ctx.connected) throw notConnected();
      return handlers[method](params && typeof params === 'object' ? params : {}, ctx);
    },
  };
}
