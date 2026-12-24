// Inspection, scope verification, and terminal approval formatting for site-built PSETs.
//
// Nothing a site writes beside the transaction is trusted on its own:
// - Every input of this wallet is matched by outpoint against Core's own `listunspent`
//   record, and any mismatch with the PSET's witness_utxo/non_witness_utxo is refused.
// - Any unfinalized input whose script belongs to this wallet but is not in `listunspent`
//   is refused so locked, spent, or hidden coins cannot be signed silently.
// - Each wallet input's sighash is checked against the provider policy (`ALL` by default;
//   `SINGLE`, `ALL|ANYONECANPAY`, `SINGLE|ANYONECANPAY` only when declared in `allowSighash`;
//   `NONE`, `RANGEPROOF`, `SINGLE` without matching output, and `DEFAULT` on segwit v0 are
//   always refused).
// - Outputs are read from the decoded transaction, treating any commitment or blinding_pubkey
//   as hidden (never counted as received by this wallet). Every covered fee output must be
//   explicit in the clear.
// - After `walletprocesspsbt` signs, the resulting PSET is decoded again and refused if any
//   input outside the approved set gained signatures.
import { amountToAtoms } from './rpc.mjs';
import { Rejected, cleanTerminalText } from './approve.mjs';

const isHex64 = (s) => typeof s === 'string' && /^[0-9a-f]{64}$/.test(s);
const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const MAX_PSET_B64_LEN = 512 * 1024;
const UNREADABLE_TX = 'this wallet cannot read that transaction, so it signs nothing';

const DECLARABLE_SIGHASH = new Set(['single', 'all|anyonecanpay', 'single|anyonecanpay']);

export function validateBase64Pset(raw) {
  if (typeof raw !== 'string') throw new Error('pset is required');
  const pset = raw.trim();
  if (!pset) throw new Error('pset is required');
  if (pset.length > MAX_PSET_B64_LEN || pset.length % 4 !== 0 || !BASE64_RE.test(pset)) {
    throw new Error(UNREADABLE_TX);
  }
  return pset;
}

export function parseAllowSighash(raw) {
  const allowed = new Set(['all']);
  if (raw == null) return allowed;
  const list = Array.isArray(raw) ? raw : (typeof raw === 'string' ? [raw] : null);
  if (!list) throw new Error('allowSighash must be a sighash name or a list of sighash names');
  for (const item of list) {
    if (typeof item !== 'string') throw new Error('allowSighash entries must be strings');
    const norm = item.trim().toLowerCase();
    if (norm === 'all') continue;
    if (!DECLARABLE_SIGHASH.has(norm)) {
      throw new Error(`unsupported allowSighash value: ${cleanTerminalText(item).slice(0, 40)}`);
    }
    allowed.add(norm);
  }
  return allowed;
}

function isTaprootKeypathScript(spkHex) {
  return typeof spkHex === 'string' && spkHex.length === 68 && spkHex.toLowerCase().startsWith('5120');
}

function normalizeInputSighash(rawSighash, spkHex, inputIndex, outputCount, allowedSighashes) {
  if (rawSighash == null || rawSighash === '') {
    return { norm: 'all', rpcSighash: null };
  }
  if (typeof rawSighash !== 'string') {
    throw new Error('transaction specifies an unsupported sighash type');
  }
  const upper = rawSighash.trim().toUpperCase();
  const lower = upper.toLowerCase();

  if (lower.includes('rangeproof') || lower === 'none' || lower === 'none|anyonecanpay') {
    throw new Error(`refusing to sign with sighash ${upper}`);
  }
  if (upper === 'DEFAULT') {
    if (!isTaprootKeypathScript(spkHex)) {
      throw new Error('refusing sighash DEFAULT on a non-taproot input');
    }
    return { norm: 'all', rpcSighash: 'DEFAULT' };
  }
  if (upper === 'ALL') {
    return { norm: 'all', rpcSighash: 'ALL' };
  }
  if (DECLARABLE_SIGHASH.has(lower)) {
    if (!allowedSighashes.has(lower)) {
      throw new Error(`sighash '${lower}' is not declared; pass allowSighash: '${lower}'`);
    }
    if ((lower === 'single' || lower === 'single|anyonecanpay') && inputIndex >= outputCount) {
      throw new Error('sighash single requires an output at the input index');
    }
    return { norm: lower, rpcSighash: upper };
  }
  throw new Error(`refusing to sign with unsupported sighash ${cleanTerminalText(upper).slice(0, 40)}`);
}

function resolveRpcSighash(walletInputs) {
  const explicit = new Set();
  let hasOmitted = false;
  let hasTaproot = false;
  let allTaproot = walletInputs.length > 0;
  for (const s of walletInputs) {
    if (s.rpcSighash == null) hasOmitted = true;
    else explicit.add(s.rpcSighash);
    if (isTaprootKeypathScript(s.scriptPubKey)) hasTaproot = true;
    else allTaproot = false;
  }
  if (explicit.size === 0) {
    if (!hasTaproot) return 'ALL';
    if (allTaproot) return 'DEFAULT';
    return null;
  }
  if (explicit.size === 1) {
    const [only] = explicit;
    if (!hasOmitted) return only;
    if (only === 'ALL' && !hasTaproot) return 'ALL';
    if (only === 'DEFAULT' && allTaproot) return 'DEFAULT';
  }
  throw new Error('Sequentia Core cannot sign inputs with mixed sighash types in one PSET');
}

function hasInputIssuance(inp, txVin) {
  return inp.issuance_value != null
    || Boolean(inp.issuance_value_commitment)
    || inp.issuance_reissuance_amount != null
    || Boolean(inp.issuance_reissuance_amount_commitment)
    || Boolean(inp.issuance_asset_entropy)
    || Boolean(inp.issuance_blinding_nonce)
    || Boolean(txVin && txVin.issuance);
}

function hasInputPegin(inp, txVin) {
  return Boolean(
    inp.pegin_bitcoin_tx
    || inp.pegin_claim_script
    || inp.pegin_txout_proof
    || inp.pegin_genesis_hash
    || inp.pegin_value != null
    || (txVin && txVin.is_pegin),
  );
}

function inputIsFinalized(inp) {
  const hasWit = Array.isArray(inp.final_scriptwitness) && inp.final_scriptwitness.length > 0;
  const hasSig = Boolean(inp.final_scriptSig && typeof inp.final_scriptSig.hex === 'string' && inp.final_scriptSig.hex.length > 0);
  return hasWit || hasSig;
}

function inputSignatureFingerprint(inp) {
  const partialKeys = inp && inp.partial_signatures && typeof inp.partial_signatures === 'object'
    ? Object.keys(inp.partial_signatures).sort().map((k) => `${k}:${inp.partial_signatures[k]}`)
    : [];
  const finalSig = inp && inp.final_scriptSig && typeof inp.final_scriptSig.hex === 'string'
    ? inp.final_scriptSig.hex : '';
  const finalWit = inp && Array.isArray(inp.final_scriptwitness)
    ? inp.final_scriptwitness.join(',') : '';
  const tapKeySig = inp && typeof inp.taproot_key_path_sig === 'string' ? inp.taproot_key_path_sig : '';
  const tapScriptSigs = inp && inp.taproot_script_path_sigs ? JSON.stringify(inp.taproot_script_path_sigs) : '';
  const unknown = inp && inp.unknown && typeof inp.unknown === 'object'
    ? Object.keys(inp.unknown).sort().map((k) => `${k}:${inp.unknown[k]}`)
    : [];
  return JSON.stringify({ partialKeys, finalSig, finalWit, tapKeySig, tapScriptSigs, unknown });
}

function extractPsbtInputUtxo(inp, vout) {
  if (inp.witness_utxo && typeof inp.witness_utxo === 'object') return inp.witness_utxo;
  if (inp.non_witness_utxo && Array.isArray(inp.non_witness_utxo.vout)) {
    const out = inp.non_witness_utxo.vout[vout];
    if (out && typeof out === 'object') return out;
  }
  return null;
}

function verifyPsbtUtxoMatchesWallet(psbtUtxo, mine) {
  if (!psbtUtxo) return;
  const spkHex = psbtUtxo.scriptPubKey && typeof psbtUtxo.scriptPubKey.hex === 'string'
    ? psbtUtxo.scriptPubKey.hex.toLowerCase() : null;
  if (!spkHex || spkHex !== mine.scriptPubKey) {
    throw new Error('a coin in that transaction does not match the coin this wallet holds');
  }
  const psbtAmtCommit = typeof psbtUtxo.amountcommitment === 'string'
    ? psbtUtxo.amountcommitment.toLowerCase()
    : (typeof psbtUtxo.valuecommitment === 'string' ? psbtUtxo.valuecommitment.toLowerCase() : null);
  const psbtAssetCommit = typeof psbtUtxo.assetcommitment === 'string'
    ? psbtUtxo.assetcommitment.toLowerCase() : null;
  const rawAmt = psbtUtxo.amount != null ? psbtUtxo.amount : psbtUtxo.value;
  const psbtAsset = typeof psbtUtxo.asset === 'string' ? psbtUtxo.asset.toLowerCase() : null;

  if (mine.amountcommitment) {
    if (!psbtAmtCommit || psbtAmtCommit !== mine.amountcommitment || rawAmt != null) {
      throw new Error('a coin in that transaction does not match the coin this wallet holds');
    }
  } else {
    if (psbtAmtCommit || rawAmt == null || amountToAtoms(rawAmt) !== mine.atoms) {
      throw new Error('a coin in that transaction does not match the coin this wallet holds');
    }
  }

  if (mine.assetcommitment) {
    if (!psbtAssetCommit || psbtAssetCommit !== mine.assetcommitment || psbtAsset != null) {
      throw new Error('a coin in that transaction does not match the coin this wallet holds');
    }
  } else {
    if (psbtAssetCommit || psbtAsset !== mine.asset) {
      throw new Error('a coin in that transaction does not match the coin this wallet holds');
    }
  }
}

function parseOutputs(decoded) {
  const txVouts = decoded.tx && Array.isArray(decoded.tx.vout) ? decoded.tx.vout : null;
  const psbtOutputs = Array.isArray(decoded.outputs) ? decoded.outputs : [];
  const count = txVouts ? txVouts.length : psbtOutputs.length;
  if (count === 0) throw new Error(UNREADABLE_TX);
  if (txVouts && psbtOutputs.length > 0 && psbtOutputs.length !== txVouts.length) {
    throw new Error(UNREADABLE_TX);
  }

  const outList = [];
  for (let j = 0; j < count; j++) {
    const pOut = psbtOutputs[j] || {};
    const tOut = txVouts ? (txVouts[j] || {}) : {};
    if (typeof pOut.status === 'string' && /^(ERROR|WARNING):/i.test(pOut.status)) {
      throw new Error('transaction carries invalid or unproven blinding data');
    }
    const scriptObj = pOut.script || tOut.scriptPubKey || null;
    const scriptHex = scriptObj && typeof scriptObj.hex === 'string' ? scriptObj.hex.toLowerCase() : '';
    const scriptType = scriptObj && typeof scriptObj.type === 'string' ? scriptObj.type : '';
    const address = scriptObj && typeof scriptObj.address === 'string' && scriptObj.address ? scriptObj.address : null;

    const isFee = scriptHex === '' && (scriptType === '' || scriptType === 'fee' || scriptType === 'nonstandard');
    const isData = /^6a([0-9a-f]{2})*$/.test(scriptHex) || scriptType === 'nulldata';
    const needsBlinding = pOut.status === 'needs blinding' || Boolean(pOut.blinding_pubkey);
    const hasCommitment = Boolean(
      pOut.value_commitment || tOut.valuecommitment
      || pOut.asset_commitment || tOut.assetcommitment
      || pOut.blinding_pubkey || pOut.ecdh_pubkey
      || needsBlinding,
    );

    const rawAsset = pOut.asset != null ? pOut.asset : tOut.asset;
    const rawAmount = pOut.amount != null ? pOut.amount : tOut.value;
    const explicitAsset = !hasCommitment && typeof rawAsset === 'string' && isHex64(rawAsset.toLowerCase())
      ? rawAsset.toLowerCase() : null;
    let explicitAtoms = null;
    if (!hasCommitment && rawAmount != null) {
      explicitAtoms = amountToAtoms(rawAmount);
      if (explicitAtoms < 0n) throw new Error(UNREADABLE_TX);
    }

    outList.push({
      index: j,
      scriptHex,
      scriptType,
      address,
      isFee,
      isData,
      hasCommitment,
      needsBlinding,
      explicitAsset,
      explicitAtoms,
      isMine: false,
    });
  }
  return outList;
}

function addMap(map, asset, atoms) {
  map.set(asset, (map.get(asset) || 0n) + atoms);
}

function formatAssetList(map, meta) {
  const parts = [];
  for (const [asset, atoms] of map.entries()) {
    parts.push(`${meta.fmt(asset, atoms)} ${meta.ticker(asset)}`);
  }
  return parts.join(', ');
}

function scopeSentence(norm) {
  if (norm === 'single|anyonecanpay') {
    return 'covers only this coin and the output at its index; other inputs and outputs can still change after signing';
  }
  if (norm === 'single') {
    return 'covers every input but only the output at its index; other outputs can still change after signing';
  }
  if (norm === 'all|anyonecanpay') {
    return 'covers every output but only this input; other inputs can still be added or removed after signing';
  }
  return null;
}

export async function signPsetWithCore({ core, meta, approver, origin, params, accountAddress }) {
  const psetB64 = validateBase64Pset(params && params.pset);
  const allowedSighashes = parseAllowSighash(params && params.allowSighash);

  let decoded;
  try {
    decoded = await core.ncall('decodepsbt', [psetB64]);
  } catch {
    throw new Error(UNREADABLE_TX);
  }
  if (!decoded || typeof decoded !== 'object' || !Array.isArray(decoded.inputs) || decoded.inputs.length === 0) {
    throw new Error(UNREADABLE_TX);
  }

  const outputs = parseOutputs(decoded);
  const rawUtxos = await core.wcall('listunspent', [0]);
  const myUtxos = new Map();
  const myScripts = new Set();
  for (const u of Array.isArray(rawUtxos) ? rawUtxos : []) {
    if (!u || u.spendable === false) continue;
    const txid = typeof u.txid === 'string' ? u.txid.toLowerCase() : null;
    const vout = Number(u.vout);
    const asset = typeof u.asset === 'string' ? u.asset.toLowerCase() : null;
    const spk = typeof u.scriptPubKey === 'string' ? u.scriptPubKey.toLowerCase() : null;
    if (!isHex64(txid) || !Number.isInteger(vout) || vout < 0 || !isHex64(asset) || !spk || u.amount == null) continue;
    const atoms = amountToAtoms(u.amount);
    if (atoms < 0n) continue;
    const explicit = !(u.amountcommitment || u.assetcommitment);
    myUtxos.set(`${txid}:${vout}`, {
      txid, vout, asset, atoms, scriptPubKey: spk,
      address: typeof u.address === 'string' ? u.address : null,
      amountcommitment: typeof u.amountcommitment === 'string' ? u.amountcommitment.toLowerCase() : null,
      assetcommitment: typeof u.assetcommitment === 'string' ? u.assetcommitment.toLowerCase() : null,
      explicit,
    });
    myScripts.add(spk);
  }

  const addrMineCache = new Map();
  async function addressIsMine(address) {
    if (!address) return false;
    if (addrMineCache.has(address)) return addrMineCache.get(address);
    try {
      const info = await core.wcall('getaddressinfo', [address]);
      const mine = Boolean(info && info.ismine === true);
      if (mine && info.scriptPubKey) myScripts.add(String(info.scriptPubKey).toLowerCase());
      addrMineCache.set(address, mine);
      return mine;
    } catch {
      addrMineCache.set(address, false);
      return false;
    }
  }
  if (accountAddress) await addressIsMine(accountAddress);

  const txVins = decoded.tx && Array.isArray(decoded.tx.vin) ? decoded.tx.vin : null;
  if (txVins && txVins.length !== decoded.inputs.length) throw new Error(UNREADABLE_TX);

  const seenOutpoints = new Set();
  const walletInputs = [];
  const preSignedWalletInputs = [];
  const foreignIssuances = [];
  const preSignFingerprints = [];
  const allSequences = [];

  for (let i = 0; i < decoded.inputs.length; i++) {
    const inp = decoded.inputs[i] || {};
    const txVin = txVins ? (txVins[i] || {}) : null;
    preSignFingerprints.push(inputSignatureFingerprint(inp));

    if (typeof inp.status === 'string' && /^(ERROR|WARNING):/i.test(inp.status)) {
      throw new Error('transaction carries invalid or unproven input blinding data');
    }

    const txidRaw = inp.previous_txid != null ? inp.previous_txid : (txVin && txVin.txid);
    const voutRaw = inp.previous_vout != null ? inp.previous_vout : (txVin && txVin.vout);
    const txid = typeof txidRaw === 'string' ? txidRaw.toLowerCase() : null;
    const vout = Number(voutRaw);
    if (!isHex64(txid) || !Number.isInteger(vout) || vout < 0) throw new Error(UNREADABLE_TX);

    const key = `${txid}:${vout}`;
    if (seenOutpoints.has(key)) throw new Error('transaction contains duplicate inputs');
    seenOutpoints.add(key);

    const sequence = inp.sequence != null ? Number(inp.sequence) : (txVin && txVin.sequence != null ? Number(txVin.sequence) : 0xffffffff);
    allSequences.push(sequence);
    const finalized = inputIsFinalized(inp);
    const psbtUtxo = extractPsbtInputUtxo(inp, vout);
    const issuance = hasInputIssuance(inp, txVin);
    const pegin = hasInputPegin(inp, txVin);

    if (myUtxos.has(key)) {
      const mine = myUtxos.get(key);
      if (issuance || pegin) {
        throw new Error("refusing to sign an issuance or peg-in on this wallet's coin");
      }
      verifyPsbtUtxoMatchesWallet(psbtUtxo, mine);
      if (finalized) {
        // Still account for pre-signed wallet inputs in the spend/net totals and prompt,
        // because the new signature commits to outputs funded by them.
        preSignedWalletInputs.push({
          index: i,
          txid,
          vout,
          asset: mine.asset,
          atoms: mine.atoms,
          explicit: mine.explicit,
          scriptPubKey: mine.scriptPubKey,
          sequence,
        });
        continue;
      }
      const { norm, rpcSighash } = normalizeInputSighash(inp.sighash, mine.scriptPubKey, i, outputs.length, allowedSighashes);
      walletInputs.push({
        index: i,
        txid,
        vout,
        asset: mine.asset,
        atoms: mine.atoms,
        explicit: mine.explicit,
        scriptPubKey: mine.scriptPubKey,
        sighashNorm: norm,
        rpcSighash,
        sequence,
      });
    } else {
      const spkObj = psbtUtxo && psbtUtxo.scriptPubKey;
      const psbtSpkHex = spkObj && typeof spkObj.hex === 'string' ? spkObj.hex.toLowerCase() : null;
      const psbtAddr = spkObj && typeof spkObj.address === 'string' ? spkObj.address : null;
      if ((psbtSpkHex && myScripts.has(psbtSpkHex)) || (psbtAddr && await addressIsMine(psbtAddr))) {
        throw new Error('that transaction spends a coin of this wallet that it does not hold unspent');
      }
      if (issuance) {
        foreignIssuances.push({ index: i, value: inp.issuance_value, reissuance: inp.issuance_reissuance_amount });
      }
    }
  }

  if (walletInputs.length === 0) {
    throw new Error('this wallet holds none of the inputs in that transaction');
  }

  const rpcSighash = resolveRpcSighash(walletInputs);

  for (const out of outputs) {
    if (out.isFee || out.isData) continue;
    if (out.address) out.isMine = await addressIsMine(out.address);
    else if (out.scriptHex && myScripts.has(out.scriptHex)) out.isMine = true;
  }

  const allCoverAllInputs = walletInputs.every((s) => !s.sighashNorm.includes('anyonecanpay'));
  const allCoverAllOutputs = walletInputs.every((s) => s.sighashNorm === 'all' || s.sighashNorm === 'all|anyonecanpay');

  let coveredSet = null;
  for (const s of walletInputs) {
    const sSet = (s.sighashNorm === 'all' || s.sighashNorm === 'all|anyonecanpay')
      ? new Set(outputs.map((o) => o.index))
      : new Set([s.index]);
    coveredSet = coveredSet == null ? sSet : new Set([...coveredSet].filter((idx) => sSet.has(idx)));
  }
  const coveredOutputs = outputs.filter((o) => coveredSet.has(o.index));

  const spentByAsset = new Map();
  const receivedByAsset = new Map();
  const feesByAsset = new Map();
  const externalOutputs = [];
  const allAssets = new Set();
  let hiddenToWalletCount = 0;
  let needsBlindingCount = 0;

  for (const s of walletInputs) {
    addMap(spentByAsset, s.asset, s.atoms);
    allAssets.add(s.asset);
  }
  for (const s of preSignedWalletInputs) {
    addMap(spentByAsset, s.asset, s.atoms);
    allAssets.add(s.asset);
  }
  for (const o of coveredOutputs) {
    if (o.needsBlinding) needsBlindingCount++;
    if (o.isFee) {
      if (!o.explicitAsset || o.explicitAtoms == null) {
        throw new Error('a fee output covered by your signature is confidential or unreadable');
      }
      addMap(feesByAsset, o.explicitAsset, o.explicitAtoms);
      allAssets.add(o.explicitAsset);
    } else if (o.isMine) {
      if (o.explicitAsset && o.explicitAtoms != null) {
        addMap(receivedByAsset, o.explicitAsset, o.explicitAtoms);
        allAssets.add(o.explicitAsset);
      } else {
        hiddenToWalletCount++;
      }
    } else {
      if (o.explicitAsset) allAssets.add(o.explicitAsset);
      externalOutputs.push(o);
    }
  }

  await Promise.all([...allAssets].map((a) => meta.precision(a)));

  const lines = [];

  for (const s of walletInputs) {
    const scope = scopeSentence(s.sighashNorm);
    if (scope) {
      lines.push(`Signature scope (input #${s.index}, ${s.sighashNorm.toUpperCase()}): ${scope}.`);
    }
  }

  const totalWalletInputCount = walletInputs.length + preSignedWalletInputs.length;
  const inputSummary = decoded.inputs.length > totalWalletInputCount
    ? `${totalWalletInputCount} of ${decoded.inputs.length} inputs`
    : `${totalWalletInputCount} ${totalWalletInputCount === 1 ? 'input' : 'inputs'}`;
  lines.push(`Wallet coins spent (${inputSummary}): ${formatAssetList(spentByAsset, meta)}`);
  for (const s of preSignedWalletInputs) {
    lines.push(`WARNING: input #${s.index} (${meta.fmt(s.asset, s.atoms)} ${meta.ticker(s.asset)}) is already pre-signed for this wallet and included above; your signature commits to this transaction.`);
  }

  for (const o of externalOutputs) {
    if (o.isData) {
      if (o.explicitAtoms != null && o.explicitAtoms > 0n && o.explicitAsset) {
        lines.push(`WARNING unspendable OP_RETURN burn: ${meta.fmt(o.explicitAsset, o.explicitAtoms)} ${meta.ticker(o.explicitAsset)}`);
      } else {
        lines.push('Data output: OP_RETURN (0 coins)');
      }
    } else if (o.explicitAsset && o.explicitAtoms != null) {
      const dest = o.address || (o.scriptHex ? `script ${o.scriptHex.slice(0, 24)}…` : 'unreadable destination');
      lines.push(`External output: ${meta.fmt(o.explicitAsset, o.explicitAtoms)} ${meta.ticker(o.explicitAsset)} -> ${dest}`);
    } else {
      const dest = o.address || (o.scriptHex ? `script ${o.scriptHex.slice(0, 24)}…` : 'unreadable destination');
      lines.push(`External output: hidden/confidential amount -> ${dest}`);
    }
  }

  if (receivedByAsset.size > 0) {
    lines.push(`Returned to your wallet (change/received): ${formatAssetList(receivedByAsset, meta)}`);
  }
  if (hiddenToWalletCount > 0) {
    lines.push(`Note: ${hiddenToWalletCount} confidential output(s) to this wallet are not counted because their amounts cannot be verified before signing.`);
  }

  const netSend = new Map();
  const netReceive = new Map();
  for (const asset of new Set([...spentByAsset.keys(), ...receivedByAsset.keys()])) {
    const diff = (spentByAsset.get(asset) || 0n) - (receivedByAsset.get(asset) || 0n);
    if (diff > 0n) netSend.set(asset, diff);
    else if (diff < 0n) netReceive.set(asset, -diff);
  }
  if (netSend.size > 0) lines.push(`You send (net): ${formatAssetList(netSend, meta)}`);
  if (netReceive.size > 0) lines.push(`You receive (net): ${formatAssetList(netReceive, meta)}`);
  if (netSend.size === 0 && netReceive.size === 0) lines.push('Net balance change: 0 (no net coins leave your wallet)');

  if (feesByAsset.size > 0) {
    const scopeNote = allCoverAllOutputs ? '' : ' (partial signature: whoever completes the transaction may change fees)';
    lines.push(`Network fee: ${formatAssetList(feesByAsset, meta)}${scopeNote}`);
  } else if (allCoverAllOutputs) {
    lines.push('Network fee: none (0)');
  } else {
    lines.push('Network fee: not covered by your signature (whoever completes the transaction sets it)');
  }

  const locktime = decoded.fallback_locktime != null
    ? Number(decoded.fallback_locktime)
    : (decoded.tx && decoded.tx.locktime != null ? Number(decoded.tx.locktime) : 0);
  const txVersion = decoded.tx_version != null
    ? Number(decoded.tx_version)
    : (decoded.tx && decoded.tx.version != null ? Number(decoded.tx.version) : 2);
  if (locktime > 0 && allSequences.some((seq) => seq !== 0xffffffff)) {
    lines.push(`Locktime: ${locktime >= 500_000_000 ? new Date(locktime * 1000).toISOString() : `block ${locktime}`}`);
  }
  if (txVersion >= 2) {
    for (const s of walletInputs) {
      if ((s.sequence & 0x80000000) === 0 && (s.sequence & 0xffff) > 0) {
        const isTime = (s.sequence & 0x00400000) !== 0;
        const val = s.sequence & 0xffff;
        lines.push(`Relative timelock on input #${s.index}: ${isTime ? `${val * 512} seconds` : `${val} blocks`} after confirmation`);
      }
    }
  }
  if (allCoverAllInputs && foreignIssuances.length > 0) {
    lines.push(`Note: ${foreignIssuances.length} non-wallet input(s) perform an asset issuance; none of your coins are used for issuance.`);
  }
  if (needsBlindingCount > 0) {
    lines.push(`Note: ${needsBlindingCount} output(s) are marked to be blinded during signing.`);
  }

  const ok = await approver.ask({
    title: 'A site asks you to sign a transaction',
    origin,
    lines,
  });
  if (!ok) throw new Rejected();

  const processed = await core.wcall('walletprocesspsbt', [psetB64, true, rpcSighash, false, false]);
  if (!processed || typeof processed.psbt !== 'string' || !processed.psbt) {
    throw new Error('Sequentia Core did not return a signed PSET');
  }

  let afterDecoded;
  try {
    afterDecoded = await core.ncall('decodepsbt', [processed.psbt]);
  } catch {
    throw new Error('Sequentia Core returned an unreadable signed PSET');
  }
  if (!afterDecoded || !Array.isArray(afterDecoded.inputs) || afterDecoded.inputs.length !== decoded.inputs.length) {
    throw new Error('signed PSET structure changed unexpectedly; refusing to return it');
  }
  const approvedIndices = new Set(walletInputs.map((s) => s.index));
  for (let i = 0; i < afterDecoded.inputs.length; i++) {
    if (approvedIndices.has(i)) continue;
    if (inputSignatureFingerprint(afterDecoded.inputs[i]) !== preSignFingerprints[i]) {
      throw new Error('wallet signed an unapproved input; refusing to return signed PSET');
    }
  }

  return { pset: processed.psbt };
}
