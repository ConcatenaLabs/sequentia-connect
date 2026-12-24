// Staking provider methods in stack.mjs: capability advertisement, session gating,
// delegation state reading, strict compressed-pubkey validation, and terminal approval
// flows for delegateToPool, undelegatePool and claimPoolRewards.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { makeStack } from '../src/stack.mjs';
import { terminalApprover } from '../src/approve.mjs';

const ORIGIN = 'https://sequentiatestnet.com';
const CTRL_A = '02' + 'aa'.repeat(32);
const CTRL_B = '03' + 'bb'.repeat(32);
const POOL_1 = '02' + '11'.repeat(32);
const POOL_2 = '03' + '22'.repeat(32);
const POLICY_ASSET = '6f0279e9ed041c3d710a9f57d0c02928416460c4b722ae3457a11eec381c526d';
const TXID_1 = 'ab'.repeat(32);
const TXID_2 = 'cd'.repeat(32);
const TXID_3 = 'ef'.repeat(32);

function makeHarness({
  withCore = true,
  withLeaves = false,
  delegations = [],
  balances = { mine: { trusted: { tSEQ: '10.00000000' }, untrusted_pending: {} } },
  labels = { tSEQ: POLICY_ASSET },
  stakerInfo = {},
  chain = 'test',
  onWcall = null,
} = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sequentia-connect-staking-'));
  const input = new PassThrough();
  const output = new PassThrough();
  let shown = '';
  output.on('data', (d) => { shown += d; });
  const approver = terminalApprover({ input, output, timeoutMs: 2000 });
  const rpcCalls = [];

  const core = withCore ? {
    async ncall(m, params = []) {
      rpcCalls.push({ kind: 'ncall', m, params });
      if (m === 'dumpassetlabels') return labels;
      if (m === 'getblockchaininfo') return { chain };
      if (m === 'getblockhash') return 'dd'.repeat(32);
      if (m === 'getstakerinfo') return stakerInfo;
      throw new Error('unexpected core ncall ' + m);
    },
    async wcall(m, params = []) {
      rpcCalls.push({ kind: 'wcall', m, params });
      if (onWcall) {
        const res = await onWcall(m, params);
        if (res !== undefined) return res;
      }
      if (m === 'listdelegations') return typeof delegations === 'function' ? delegations() : delegations;
      if (m === 'getbalances') return typeof balances === 'function' ? balances() : balances;
      if (m === 'getnewaddress') return 'tb1qstaking';
      if (m === 'getaddressinfo') return { unconfidential: 'tb1qstaking' };
      throw new Error('unexpected core wcall ' + m);
    },
  } : null;

  const leaves = withLeaves ? {
    async call(args) {
      if (args[0] === 'info') return { chain: 'test', genesis_hash: 'dd'.repeat(32) };
      if (args[0] === 'address') return { address: 'tb1qleaf' };
      throw new Error('unexpected leaves call ' + args.join(' '));
    },
  } : null;

  const stack = makeStack({
    cfg: { mode: 'user' },
    core,
    bitcoin: null,
    lightning: [],
    leaves,
    approver,
    datadir: dir,
    version: 'test',
  });

  const ctx = { origin: ORIGIN, connected: true, grant: async (a) => a, emit: () => {} };
  const anonCtx = { origin: ORIGIN, connected: false, grant: async (a) => a, emit: () => {} };

  const nextPrompt = async (from = 0) => {
    for (let i = 0; i < 200 && !shown.slice(from).includes('Approve? Type yes or no: '); i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
    return shown.slice(from);
  };

  return {
    stack,
    ctx,
    anonCtx,
    rpcCalls,
    shown: () => shown,
    say: (s) => input.write(s + '\n'),
    nextPrompt,
    close: () => { approver.close(); fs.rmSync(dir, { recursive: true, force: true }); },
  };
}

test('capabilities advertise all 4 staking methods only when Core wallet is configured and enforce connected sessions', async () => {
  const stakingMethods = ['getDelegationState', 'delegateToPool', 'undelegatePool', 'claimPoolRewards'];

  const withCore = makeHarness({ withCore: true });
  try {
    const caps = await withCore.stack.handle('getCapabilities', {}, withCore.anonCtx);
    for (const m of stakingMethods) {
      assert.ok(caps.methods.includes(m), `expected ${m} in capabilities`);
    }
    for (const m of stakingMethods) {
      await assert.rejects(
        () => withCore.stack.handle(m, { signer: POOL_1 }, withCore.anonCtx),
        (e) => e.code === 'no_session' && /not connected/.test(e.message),
      );
    }
    assert.equal(withCore.shown(), '');
  } finally {
    withCore.close();
  }

  const withoutCore = makeHarness({ withCore: false, withLeaves: true });
  try {
    const caps = await withoutCore.stack.handle('getCapabilities', {}, withoutCore.anonCtx);
    for (const m of stakingMethods) {
      assert.equal(caps.methods.includes(m), false, `expected ${m} absent without Core`);
      await assert.rejects(
        () => withoutCore.stack.handle(m, { signer: POOL_1 }, withoutCore.ctx),
        new RegExp(`this wallet does not serve ${m}`),
      );
    }
  } finally {
    withoutCore.close();
  }
});

test('getDelegationState maps empty, undelegated, active, waiting, and getstakerinfo fallback states accurately', async () => {
  // 1. Empty wallet (no staker keys), trusted + untrusted_pending tSEQ.
  const hEmpty = makeHarness({
    delegations: [],
    balances: { mine: { trusted: { tSEQ: '5.50000000' }, untrusted_pending: { tSEQ: '0.25000000' } } },
  });
  try {
    const st = await hEmpty.stack.handle('getDelegationState', {}, hEmpty.ctx);
    assert.deepEqual(st, {
      stakerPubkey: null,
      state: 'none',
      poolSigner: null,
      recordAtoms: '0',
      recordTxid: null,
      stakedAtoms: '0',
      liquidTseqAtoms: '575000000',
      canJoin: false,
      canMove: false,
      canLeave: false,
      pendingNotice: null,
    });
    assert.equal(hEmpty.shown(), '', 'read-only method never prompts');
  } finally {
    hEmpty.close();
  }

  // 2. Undelegated staker key with liquid tSEQ vs without liquid tSEQ.
  let liquid = '2.00000000';
  const hUndelegated = makeHarness({
    delegations: [{ controller: CTRL_A, signer: CTRL_A, delegated: false, weight: '9007199254740993' }],
    balances: () => ({ mine: { trusted: { tSEQ: liquid }, untrusted_pending: {} } }),
  });
  try {
    const st1 = await hUndelegated.stack.handle('getDelegationState', {}, hUndelegated.ctx);
    assert.deepEqual(st1, {
      stakerPubkey: CTRL_A,
      state: 'none',
      poolSigner: null,
      recordAtoms: '0',
      recordTxid: null,
      stakedAtoms: '9007199254740993',
      liquidTseqAtoms: '200000000',
      canJoin: true,
      canMove: false,
      canLeave: false,
      pendingNotice: null,
    });
    liquid = '0.00000000';
    const st2 = await hUndelegated.stack.handle('getDelegationState', {}, hUndelegated.ctx);
    assert.equal(st2.liquidTseqAtoms, '0');
    assert.equal(st2.canJoin, false);
  } finally {
    hUndelegated.close();
  }

  // 3. Confirmed delegation in-pool (and multi-row preference for active delegation).
  const hInPool = makeHarness({
    delegations: [
      { controller: CTRL_B, signer: CTRL_B, delegated: false, weight: 9000000000 },
      {
        controller: CTRL_A,
        signer: POOL_1,
        delegated: true,
        weight: 5000000000,
        record: { txid: TXID_1, vout: 0, amount: '0.00100000', confirmed: true, changing: false },
      },
    ],
    balances: { mine: { trusted: { [POLICY_ASSET]: '1.25000000' }, untrusted_pending: {} } },
  });
  try {
    const st = await hInPool.stack.handle('getDelegationState', {}, hInPool.ctx);
    assert.deepEqual(st, {
      stakerPubkey: CTRL_A,
      state: 'in-pool',
      poolSigner: POOL_1,
      recordAtoms: '100000',
      recordTxid: TXID_1,
      stakedAtoms: '5000000000',
      liquidTseqAtoms: '125000000',
      canJoin: false,
      canMove: true,
      canLeave: true,
      pendingNotice: null,
    });
  } finally {
    hInPool.close();
  }

  // 4. Waiting states: unconfirmed join and pending change (re-point/reclaim), plus getstakerinfo fallback.
  const hWaitingJoin = makeHarness({
    delegations: [{
      controller: CTRL_A,
      signer: CTRL_A,
      delegated: false,
      record: { txid: TXID_2, vout: 1, amount: 0.001, confirmed: false, changing: false },
    }],
    stakerInfo: { [CTRL_A]: { weight: 3000000000, blspubkey: '', delegated: false } },
    balances: { mine: { trusted: { SEQ: '3.00000000' }, untrusted_pending: {} } },
    chain: 'sequentia',
  });
  try {
    const st = await hWaitingJoin.stack.handle('getDelegationState', {}, hWaitingJoin.ctx);
    assert.deepEqual(st, {
      stakerPubkey: CTRL_A,
      state: 'waiting',
      poolSigner: null,
      recordAtoms: '100000',
      recordTxid: TXID_2,
      stakedAtoms: '3000000000',
      liquidTseqAtoms: '300000000',
      canJoin: false,
      canMove: false,
      canLeave: false,
      pendingNotice: 'Your delegation is waiting to confirm.',
    });
  } finally {
    hWaitingJoin.close();
  }

  const hChanging = makeHarness({
    delegations: [{
      controller: CTRL_A,
      signer: POOL_1,
      delegated: true,
      weight: 4000000000,
      record: { txid: TXID_1, vout: 0, amount: '0.00100000', confirmed: true, changing: true },
    }],
  });
  try {
    const st = await hChanging.stack.handle('getDelegationState', {}, hChanging.ctx);
    assert.equal(st.state, 'waiting');
    assert.equal(st.poolSigner, POOL_1);
    assert.equal(st.canJoin, false);
    assert.equal(st.canMove, false);
    assert.equal(st.canLeave, false);
    assert.match(st.pendingNotice, /waiting to confirm/);
  } finally {
    hChanging.close();
  }
});

test('delegateToPool validates signer strictly, enforces pre-prompt guards, rejects on no, and executes join and move on yes', async () => {
  const delegateCalls = [];
  let rows = [{ controller: CTRL_A, signer: CTRL_A, delegated: false, weight: 5000000000 }];
  const h = makeHarness({
    delegations: () => rows,
    onWcall: async (m, params) => {
      if (m === 'delegatestake') {
        delegateCalls.push(params);
        const isMove = rows.some((r) => r.delegated === true);
        return isMove
          ? { txid: TXID_2, controller: CTRL_A, signer: params[0], previous_signer: POOL_1 }
          : { txid: TXID_1, controller: CTRL_A, signer: params[0] };
      }
      return undefined;
    },
  });

  try {
    // Invalid signer pubkeys rejected before any Core RPC or terminal prompt.
    const badPubkeys = [
      undefined, null, '', 123, {},
      '04' + '11'.repeat(64),      // uncompressed
      '01' + '11'.repeat(32),      // bad prefix
      '02' + '11'.repeat(31),      // too short (64 hex)
      '02' + '11'.repeat(33),      // too long (68 hex)
      ' ' + POOL_1,                // leading space
      POOL_1 + '\x1b[2A',          // ANSI injection
      '02' + 'zz'.repeat(32),      // non-hex
    ];
    for (const bad of badPubkeys) {
      await assert.rejects(
        () => h.stack.handle('delegateToPool', { signer: bad }, h.ctx),
        (e) => e.code === 'INVALID_PARAMS' && /signer must be a 66-hex-character compressed public key/.test(e.message),
      );
    }
    assert.equal(h.rpcCalls.filter((c) => c.kind === 'wcall').length, 0);
    assert.equal(h.shown(), '');

    // Cannot delegate to own controller key.
    await assert.rejects(
      () => h.stack.handle('delegateToPool', { signer: CTRL_A }, h.ctx),
      (e) => e.code === 'INVALID_PARAMS' && /cannot delegate to your own staker key/.test(e.message),
    );
    assert.equal(h.shown(), '');

    // Join: rejected on "no" (delegatestake never called). Also verifies uppercase hex normalizes to lowercase.
    const rejP = h.stack.handle('delegateToPool', { signer: POOL_1.toUpperCase() }, h.ctx);
    const p1 = await h.nextPrompt(0);
    assert.match(p1, /A site asks to delegate your stake to a pool/);
    assert.match(p1, new RegExp(`from ${ORIGIN}`));
    assert.match(p1, /Action: Join pool/);
    assert.match(p1, new RegExp(`Target pool signer: ${POOL_1}`));
    assert.match(p1, /Staked weight: 50 tSEQ/);
    let mark = h.shown().length;
    h.say('no');
    await assert.rejects(() => rejP, (e) => e.code === 'rejected' && /rejected/.test(e.message));
    assert.equal(delegateCalls.length, 0);

    // Join: approved on "yes".
    const joinP = h.stack.handle('delegateToPool', { signer: POOL_1 }, h.ctx);
    await h.nextPrompt(mark);
    h.say('yes');
    const joinRes = await joinP;
    mark = h.shown().length;
    assert.deepEqual(joinRes, { txid: TXID_1, action: 'join', poolSigner: POOL_1 });
    assert.deepEqual(delegateCalls, [[POOL_1]]);

    // Now wallet is delegated to POOL_1: same pool refused before prompt.
    rows = [{
      controller: CTRL_A,
      signer: POOL_1,
      delegated: true,
      weight: 5000000000,
      record: { txid: TXID_1, vout: 0, amount: '0.00100000', confirmed: true, changing: false },
    }];
    await assert.rejects(
      () => h.stack.handle('delegateToPool', { signer: POOL_1 }, h.ctx),
      (e) => e.code === 'ALREADY_DELEGATED' && /already delegated to that pool/.test(e.message),
    );
    assert.equal(h.shown().length, mark);

    // Move to POOL_2: prompt clearly shows move, old signer, target signer, and pot warning.
    const moveP = h.stack.handle('delegateToPool', { signer: POOL_2 }, h.ctx);
    const p2 = await h.nextPrompt(mark);
    assert.match(p2, /A site asks to move your stake delegation/);
    assert.match(p2, /Action: Move delegation to a new pool/);
    assert.match(p2, new RegExp(`Current pool signer: ${POOL_1}`));
    assert.match(p2, new RegExp(`Target pool signer: ${POOL_2}`));
    assert.match(p2, /forfeited on move/);
    h.say('y');
    const moveRes = await moveP;
    mark = h.shown().length;
    assert.deepEqual(moveRes, { txid: TXID_2, action: 'move', poolSigner: POOL_2 });
    assert.deepEqual(delegateCalls, [[POOL_1], [POOL_2]]);

    // Pending change refuses before prompt.
    rows[0].record.changing = true;
    await assert.rejects(
      () => h.stack.handle('delegateToPool', { signer: POOL_2 }, h.ctx),
      /waiting to confirm/,
    );
    assert.equal(h.shown().length, mark);

    // Multi-key wallet passes controller explicitly to delegatestake.
    rows = [
      { controller: CTRL_B, signer: CTRL_B, delegated: false, weight: 1000000000 },
      {
        controller: CTRL_A,
        signer: POOL_1,
        delegated: true,
        weight: 5000000000,
        record: { txid: TXID_1, vout: 0, amount: '0.00100000', confirmed: true, changing: false },
      },
    ];
    const multiP = h.stack.handle('delegateToPool', { signer: POOL_2 }, h.ctx);
    await h.nextPrompt(mark);
    h.say('yes');
    const multiRes = await multiP;
    assert.deepEqual(multiRes, { txid: TXID_2, action: 'move', poolSigner: POOL_2 });
    assert.deepEqual(delegateCalls[2], [POOL_2, null, CTRL_A]);
  } finally {
    h.close();
  }
});

test('undelegatePool checks state, shows pot forfeit warning, rejects on no, and executes leave on yes', async () => {
  const leaveCalls = [];
  let rows = [];
  const h = makeHarness({
    delegations: () => rows,
    onWcall: async (m, params) => {
      if (m === 'undelegatestake') {
        leaveCalls.push(params);
        return { txid: TXID_3, amount: '0.00099000', fee: '0.00001000', destination: 'tb1qstaking', reclaimed: [] };
      }
      return undefined;
    },
  });

  try {
    // Not delegating: refused before prompt.
    await assert.rejects(
      () => h.stack.handle('undelegatePool', {}, h.ctx),
      (e) => e.code === 'NOT_DELEGATED' && /not delegating any stake/.test(e.message),
    );
    assert.equal(h.shown(), '');

    // Unconfirmed delegation: refused before prompt.
    rows = [{
      controller: CTRL_A,
      signer: CTRL_A,
      delegated: false,
      weight: 5000000000,
      record: { txid: TXID_1, vout: 0, amount: '0.00100000', confirmed: false, changing: false },
    }];
    await assert.rejects(() => h.stack.handle('undelegatePool', {}, h.ctx), /still waiting to confirm/);
    assert.equal(h.shown(), '');

    // Confirmed delegation: rejection refuses without calling undelegatestake.
    rows = [{
      controller: CTRL_A,
      signer: POOL_1,
      delegated: true,
      weight: 5000000000,
      record: { txid: TXID_1, vout: 0, amount: '0.00100000', confirmed: true, changing: false },
    }];
    const rejP = h.stack.handle('undelegatePool', {}, h.ctx);
    const prompt1 = await h.nextPrompt(0);
    assert.match(prompt1, /A site asks to leave your staking pool/);
    assert.match(prompt1, new RegExp(`from ${ORIGIN}`));
    assert.match(prompt1, new RegExp(`Current pool signer: ${POOL_1}`));
    assert.match(prompt1, /Record value returned \(minus fee\): 0\.001 tSEQ/);
    assert.match(prompt1, /forfeits any unclaimed proportional share/i);
    let mark = h.shown().length;
    h.say('no');
    await assert.rejects(() => rejP, (e) => e.code === 'rejected');
    assert.equal(leaveCalls.length, 0);

    // Approval executes undelegatestake and returns { txid, action: 'leave' }.
    const okP = h.stack.handle('undelegatePool', {}, h.ctx);
    await h.nextPrompt(mark);
    mark = h.shown().length;
    h.say('yes');
    const res = await okP;
    assert.deepEqual(res, { txid: TXID_3, action: 'leave' });
    assert.deepEqual(leaveCalls, [[]]);

    // Multi-key wallet scopes undelegatestake to the displayed controller.
    rows = [
      { controller: CTRL_B, signer: CTRL_B, delegated: false, weight: 1000000000 },
      {
        controller: CTRL_A,
        signer: POOL_1,
        delegated: true,
        weight: 5000000000,
        record: { txid: TXID_1, vout: 0, amount: '0.00100000', confirmed: true, changing: false },
      },
    ];
    const multiP = h.stack.handle('undelegatePool', {}, h.ctx);
    await h.nextPrompt(mark);
    h.say('yes');
    const multiRes = await multiP;
    assert.deepEqual(multiRes, { txid: TXID_3, action: 'leave' });
    assert.deepEqual(leaveCalls[1], [CTRL_A]);
  } finally {
    h.close();
  }
});

test('claimPoolRewards validates signer and optional controller, requires terminal approval, and converts Core amounts to atoms', async () => {
  const claimCalls = [];
  const h = makeHarness({
    onWcall: async (m, params) => {
      if (m === 'claimpoolrewards') {
        claimCalls.push(params);
        return {
          txid: TXID_3,
          rounds: 2,
          paid_to_you: { [POLICY_ASSET]: '0.50000000' },
          distributed: { [POLICY_ASSET]: '5.00000000' },
          repotted: { [POLICY_ASSET]: '0.00010000' },
          fee: '0.00002000',
          margin: '0.00048000',
          delegators_paid: 12,
        };
      }
      return undefined;
    },
  });

  try {
    // Invalid signer or controller rejected before any RPC or terminal prompt.
    for (const bad of [undefined, null, '', '04' + '11'.repeat(64), '02' + '11'.repeat(31), POOL_1 + '\n']) {
      await assert.rejects(
        () => h.stack.handle('claimPoolRewards', { signer: bad }, h.ctx),
        (e) => e.code === 'INVALID_PARAMS' && /signer must be a 66-hex-character compressed public key/.test(e.message),
      );
    }
    for (const badCtrl of ['', 'not-a-key', '04' + 'aa'.repeat(64), CTRL_A + '\x1b[2K', 42]) {
      await assert.rejects(
        () => h.stack.handle('claimPoolRewards', { signer: POOL_1, controller: badCtrl }, h.ctx),
        (e) => e.code === 'INVALID_PARAMS' && /controller must be a 66-hex-character compressed public key/.test(e.message),
      );
    }
    assert.equal(h.rpcCalls.filter((c) => c.kind === 'wcall').length, 0);
    assert.equal(h.shown(), '');

    // Rejection does not call claimpoolrewards.
    const rejP = h.stack.handle('claimPoolRewards', { signer: POOL_1 }, h.ctx);
    const prompt1 = await h.nextPrompt(0);
    assert.match(prompt1, /A site asks to claim staking pool rewards/);
    assert.match(prompt1, new RegExp(`from ${ORIGIN}`));
    assert.match(prompt1, new RegExp(`Pool signer: ${POOL_1}`));
    assert.match(prompt1, /Delegator controller: wallet default/);
    let mark = h.shown().length;
    h.say('no');
    await assert.rejects(() => rejP, (e) => e.code === 'rejected');
    assert.equal(claimCalls.length, 0);

    // Approval without controller calls claimpoolrewards([signer]) and converts amounts to atoms.
    const ok1P = h.stack.handle('claimPoolRewards', { signer: POOL_1 }, h.ctx);
    await h.nextPrompt(mark);
    mark = h.shown().length;
    h.say('yes');
    const res1 = await ok1P;
    assert.deepEqual(res1, {
      txid: TXID_3,
      poolSigner: POOL_1,
      rounds: 2,
      delegatorsPaid: 12,
      paidToYou: { [POLICY_ASSET]: '50000000' },
      distributed: { [POLICY_ASSET]: '500000000' },
      repotted: { [POLICY_ASSET]: '10000' },
      feeAtoms: '2000',
      marginAtoms: '48000',
    });
    assert.deepEqual(claimCalls, [[POOL_1]]);

    // Approval with explicit controller shows controller in prompt and passes [signer, controller].
    const ok2P = h.stack.handle('claimPoolRewards', { signer: POOL_2, controller: CTRL_A }, h.ctx);
    const prompt2 = await h.nextPrompt(mark);
    assert.match(prompt2, new RegExp(`Pool signer: ${POOL_2}`));
    assert.match(prompt2, new RegExp(`Delegator controller: ${CTRL_A}`));
    h.say('yes');
    const res2 = await ok2P;
    assert.equal(res2.txid, TXID_3);
    assert.equal(res2.poolSigner, POOL_2);
    assert.equal(res2.controller, CTRL_A);
    assert.deepEqual(claimCalls[1], [POOL_2, CTRL_A]);
  } finally {
    h.close();
  }
});
