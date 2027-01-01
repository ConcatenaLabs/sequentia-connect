// Optional seqdex hooks, keyed by provider method. A read takes
// { origin, method, params }. A signing hook's prepare takes the same and
// returns { params, review, commitment } from the wallet's independent
// reading, without signing, reserving coins or changing the vault.
// confirm receives all five fields and the approval digest. It must rebuild
// the operation, check the wallet commitment and consume the quote once.
// The provider digest is a receipt for the review, never a signing request.
import { createHash } from 'node:crypto';
import { Rejected } from './approve.mjs';
import { codedError, normalize, hex, approvalDisplay, creditResult, accountResult } from './seqdex-terms.mjs';

const GROUPS = {
  'paylock': ['dexFillPayLock'],
  'confidential-btc': ['dexSwapConfidentialBtc'],
  'fee-credit': ['getFeeCreditStatus'],
  'perp-vault': ['getPerpAccount', 'openPerpAccount', 'placePerpOrder', 'splicePerpAccount', 'pledgePerpBtc', 'exitPerpAccount'],
  'perp-btc-pairs': ['placePerpOrder'],
};
const METHODS = new Set(Object.values(GROUPS).flat());
const READS = new Set(['getPerpAccount', 'getFeeCreditStatus']);

function mismatch(why) {
  throw codedError('SEQDEX_MISMATCH', why + '. Nothing was signed.');
}

function digest(payload, display) {
  try {
    return createHash('sha256').update(JSON.stringify([payload, display])).digest('hex');
  } catch {
    mismatch('Unreadable approval terms');
  }
}

// A wallet error can contain private transaction data. Only fixed messages
// and validated result fields go back through the website channel.
async function walletCall(run, project = (r) => r, confirming = false) {
  try {
    const result = await run();
    if (!result || result.ok === false || result.error) throw new Error();
    return project(result);
  } catch (e) {
    if (e?.code === 'SEQDEX_UNAVAILABLE') throw codedError('SEQDEX_UNAVAILABLE', 'This operation is unavailable in this wallet.');
    if (e?.code === 'SEQDEX_MISMATCH') mismatch('The wallet refused a change to the terms');
    throw codedError('SEQDEX_FAILED', confirming
      ? 'The wallet could not confirm the outcome. Check your wallet before trying again.'
      : 'The wallet could not verify the request.');
  }
}

function receipt(method, params, review, result) {
  if (method === 'placePerpOrder') {
    if (result.filled !== params.size || result.state_seq !== String(BigInt(review.state_seq) + 1n)) throw new Error();
    return { filled: result.filled, state_seq: result.state_seq };
  }
  if (params.paylock || params.paylock_covenant) {
    if (!['pending', 'settled'].includes(result.state)) throw new Error();
    return { swapId: hex(result.swapId, 'swap id'), state: result.state };
  }
  return { txid: hex(result.txid, 'transaction id') };
}

function quote(intent, plan) {
  try {
    const params = normalize(intent.method, plan.params);
    if (JSON.stringify(params) !== JSON.stringify(intent.params)) throw new Error();
    return { ...intent, review: structuredClone(plan.review), commitment: hex(plan.commitment, 'wallet commitment') };
  } catch {
    mismatch('The wallet quote differs from the request');
  }
}

export function createSeqdexProvider({ backend, approver, meta, notConnected }) {
  const supported = (name) => {
    const hook = backend?.[name];
    return READS.has(name) ? typeof hook === 'function'
      : typeof hook?.prepare === 'function' && typeof hook.confirm === 'function';
  };
  const methods = [...METHODS].filter(supported);
  const features = Object.keys(GROUPS).filter((key) => GROUPS[key].every(supported));

  async function request(method, raw = {}, ctx) {
    const { origin } = ctx;
    if (!ctx.connected || !origin) throw notConnected();
    if (!supported(method)) throw codedError('SEQDEX_UNAVAILABLE', method + ' is unavailable in this wallet.');
    const params = normalize(method, raw);
    const intent = { origin, method, params };
    const hook = backend[method];
    const { prepare, confirm } = hook;

    // Fixed-wallet engines enforce the lock in their hooks. Engines that can
    // switch wallets also expose the current generation and unlock state.
    async function checkWallet() {
      const state = await walletCall(async () => ({
        unlocked: backend.unlocked == null || await backend.unlocked() === true,
        generation: await backend.walletGen?.(),
      }));
      if (!ctx.connected || ctx.origin !== origin) throw notConnected();
      if (!state.unlocked) throw new Error('the wallet is locked');
      if (backend[method] !== hook || hook.prepare !== prepare || hook.confirm !== confirm) mismatch('The wallet changed');
      return state.generation;
    }
    const generation = await checkWallet();
    const recheck = async () => {
      if (await checkWallet() !== generation) mismatch('The wallet changed');
    };
    if (READS.has(method)) {
      const result = await walletCall(() => hook(structuredClone(intent)),
        method === 'getFeeCreditStatus' ? (r) => creditResult(params, r) : accountResult);
      await recheck();
      return result;
    }

    const plan = await walletCall(() => prepare.call(hook, structuredClone(intent)));
    const payload = quote(intent, plan);
    await meta.ready;
    let display;
    try {
      display = approvalDisplay(meta, origin, method, params, payload.review);
    } catch (e) {
      mismatch(e.code === 'INVALID_PARAMS' ? e.message.slice('INVALID_PARAMS: '.length) : 'Unreadable wallet quote');
    }
    await recheck();
    const expected = digest(payload, display);
    display.digest = expected;
    let approved;
    try { approved = await approver.ask(display); }
    catch (e) {
      if (e instanceof Rejected) throw new Rejected();
      throw codedError('SEQDEX_FAILED', 'The wallet could not obtain approval.');
    }
    if (approved !== true) throw new Rejected();
    await recheck();

    // The terminal answers this particular prompt with a boolean. Recheck
    // both the prompt it received and the original plan before confirmation.
    const { digest: shown, ...visible } = display;
    if (shown !== expected || digest(quote(intent, plan), visible) !== expected) {
      mismatch('The approval differs from the terms shown');
    }
    return walletCall(() => confirm.call(hook, { ...structuredClone(payload), digest: expected }),
      (r) => receipt(method, params, payload.review, r), true);
  }
  return { methods, features, handles: (method) => METHODS.has(method), request };
}
