// Staking provider methods in stack.mjs: capability advertisement, session gating,
// delegation state reading, on-curve compressed-pubkey validation, buildonly/sendbuilt/dropbuilt
// dry-runs, TOCTOU protection, explicit controller scoping, and terminal approval flows.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { makeStack } from '../src/stack.mjs';
import { terminalApprover } from '../src/approve.mjs';
import { secp256k1 } from '../vendor/btc.js';
import { bytesToHex } from '../vendor/covenant.js';

const pubFromByte = (b) => bytesToHex(secp256k1.getPublicKey(Uint8Array.from({ length: 32 }, (_, i) => (i === 31 ? b : 0)), true));

const ORIGIN = 'https://sequentiatestnet.com';
const CTRL_A = pubFromByte(1);
const CTRL_B = pubFromByte(2);
const POOL_1 = pubFromByte(3);
const POOL_2 = pubFromByte(4);
const OFF_CURVE_1 = '02' + '11'.repeat(32);
const OFF_CURVE_ZERO = '02' + '00'.repeat(32);
const OFF_CURVE_FF = '02' + 'ff'.repeat(32);
const POLICY_ASSET = '6f0279e9ed041c3d710a9f57d0c02928416460c4b722ae3457a11eec381c526d';
const OTHER_ASSET = '99'.repeat(32);
const AUTH_TXID = '10'.repeat(32);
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

test('capabilities advertise all 5 staking methods only when Core is configured, connect discloses staking visibility, and sessions are enforced', async () => {
  const stakingMethods = ['getStakerPublicKey', 'getDelegationState', 'delegateToPool', 'undelegatePool', 'claimPoolRewards'];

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

    // connect prompt discloses staking delegation visibility when Core is configured.
    const connectP = withCore.stack.handle('connect', {}, withCore.anonCtx);
    const prompt = await withCore.nextPrompt(0);
    assert.match(prompt, /staking delegation status/);
    assert.match(prompt, /staking actions/);
    withCore.say('yes');
    const acc = await connectP;
    assert.equal(acc.address, 'tb1qstaking');

    // getStakerPublicKey returns null when empty (read-only, no prompt).
    const mark = withCore.shown().length;
    assert.deepEqual(await withCore.stack.handle('getStakerPublicKey', {}, withCore.ctx), { staker_pubkey: null });
    assert.equal(withCore.shown().length, mark);
  } finally {
    withCore.close();
  }

  const withKey = makeHarness({
    delegations: [
      { controller: CTRL_B, signer: CTRL_B, delegated: false, weight: 1000000000 },
      { controller: CTRL_A, signer: POOL_1, delegated: true, weight: 5000000000, record: { txid: TXID_1, vout: 0, amount: '0.00100000', confirmed: true, changing: false } },
    ],
  });
  try {
    assert.deepEqual(await withKey.stack.handle('getStakerPublicKey', {}, withKey.ctx), { staker_pubkey: CTRL_A });
    assert.equal(withKey.shown(), '');
  } finally {
    withKey.close();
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

test('getDelegationState maps empty, undelegated, active, waiting, fallback, and ignores unrelated SEQ label on testnet', async () => {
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

  // 2. Zero native tSEQ on testnet is NOT fooled by an unrelated asset labeled "SEQ".
  const hFakeSeq = makeHarness({
    chain: 'test',
    labels: { tSEQ: POLICY_ASSET, SEQ: OTHER_ASSET },
    delegations: [{ controller: CTRL_A, signer: CTRL_A, delegated: false, weight: 5000000000 }],
    balances: { mine: { trusted: { SEQ: '999.00000000' }, untrusted_pending: { SEQ: '1.00000000' } } },
  });
  try {
    const st = await hFakeSeq.stack.handle('getDelegationState', {}, hFakeSeq.ctx);
    assert.equal(st.liquidTseqAtoms, '0');
    assert.equal(st.canJoin, false);
  } finally {
    hFakeSeq.close();
  }

  // 3. Undelegated staker key with >2^53 atoms weight and liquid tSEQ vs zero liquid tSEQ.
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

  // 4. Confirmed delegation in-pool (and multi-row preference for active delegation).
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

  // 5. Waiting states (unconfirmed join + getstakerinfo fallback on mainnet, and changing record).
  const hWaitingJoin = makeHarness({
    delegations: [{
      controller: CTRL_A,
      signer: CTRL_A,
      delegated: false,
      record: { txid: TXID_2, vout: 1, amount: 0.001, confirmed: false, changing: false },
    }],
    stakerInfo: { [CTRL_A]: { weight: 3000000000, blspubkey: '', delegated: false } },
    balances: { mine: { trusted: { SEQ: '3.00000000' }, untrusted_pending: {} } },
    labels: { SEQ: POLICY_ASSET },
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

test('delegateToPool validates on-curve pubkeys, uses buildonly/sendbuilt/dropbuilt with explicit controller, shows real amounts/fees, and preserves full result fields', async () => {
  const buildCalls = [];
  const sendCalls = [];
  const dropCalls = [];
  let rows = [{ controller: CTRL_A, signer: CTRL_A, delegated: false, weight: 5000000000 }];

  const h = makeHarness({
    delegations: () => rows,
    onWcall: async (m, params) => {
      if (m === 'buildonly') {
        buildCalls.push(params);
        const [cmd, args] = params;
        assert.equal(cmd, 'delegatestake');
        const isMove = rows.some((r) => r.delegated === true);
        if (isMove) {
          return {
            result: {
              txid: TXID_2,
              controller: args[2],
              signer: args[0],
              previous_signer: POOL_1,
              record_amount: '0.00099500',
              fee: '0.00000500',
              delegated_weight: 5000000000,
              note: 'the delegation moves when this confirms',
            },
            transactions: [{
              txid: TXID_2,
              hex: '0200move',
              fee: '0.00000500',
              inputs: [{ txid: TXID_1, vout: 0 }],
              outputs: [{ n: 0, amount: '0.00099500', kind: 'delegation', controller: args[2], signer: args[0] }],
            }],
          };
        }
        return {
          result: {
            txid: TXID_1,
            authorization_txid: AUTH_TXID,
            controller: args[2],
            signer: args[0],
            record_amount: '0.00100000',
            delegated_weight: 5000000000,
            note: 'delegation counts once confirmed',
          },
          transactions: [
            {
              txid: AUTH_TXID,
              hex: '0200auth',
              fee: '0.00000200',
              inputs: [],
              outputs: [
                { n: 0, amount: '0.00100300', kind: 'address', mine: true, change: false },
                { n: 1, amount: '9.99899500', kind: 'address', mine: true, change: true },
              ],
            },
            {
              txid: TXID_1,
              hex: '0200join',
              fee: '0.00000300',
              inputs: [{ txid: AUTH_TXID, vout: 0, built_here: true }],
              outputs: [{ n: 0, amount: '0.00100000', kind: 'delegation', controller: args[2], signer: args[0] }],
            },
          ],
        };
      }
      if (m === 'sendbuilt') {
        sendCalls.push(params[0]);
        return { sent: params[0].map((_, i) => `sent-${i}`) };
      }
      if (m === 'dropbuilt') {
        dropCalls.push(params[0]);
        return { dropped: params[0].length };
      }
      return undefined;
    },
  });

  try {
    // Malformed AND off-curve compressed pubkeys rejected before any wallet RPC or prompt.
    const badPubkeys = [
      undefined, null, '', 123, {},
      '04' + '11'.repeat(64),      // uncompressed
      '01' + '11'.repeat(32),      // bad prefix
      '02' + '11'.repeat(31),      // too short
      '02' + '11'.repeat(33),      // too long
      ' ' + POOL_1,                // leading space
      POOL_1 + '\x1b[2A',          // ANSI injection
      '02' + 'zz'.repeat(32),      // non-hex
      OFF_CURVE_1,                 // valid hex/prefix, NOT on secp256k1 curve
      OFF_CURVE_ZERO,              // x=0 off-curve
      OFF_CURVE_FF,                // x>=p off-curve
    ];
    for (const bad of badPubkeys) {
      await assert.rejects(
        () => h.stack.handle('delegateToPool', { signer: bad }, h.ctx),
        (e) => e.code === 'INVALID_PARAMS' && /compressed secp256k1 public key/.test(e.message),
      );
    }
    assert.equal(h.rpcCalls.filter((c) => c.kind === 'wcall').length, 0);
    assert.equal(h.shown(), '');

    // Self-delegation rejected before buildonly or prompt with SELF_DELEGATION.
    await assert.rejects(
      () => h.stack.handle('delegateToPool', { signer: CTRL_A }, h.ctx),
      (e) => e.code === 'SELF_DELEGATION' && /cannot delegate to your own staker key/.test(e.message),
    );
    assert.equal(buildCalls.length, 0);
    assert.equal(h.shown(), '');

    // Join rejected on "no": explicit [signer, null, controller] passed even for single-row wallet,
    // prompt shows real buildonly amounts/fees/note/staker key, dropbuilt called, sendbuilt NOT called.
    const rejP = h.stack.handle('delegateToPool', { signer: POOL_1.toUpperCase() }, h.ctx);
    const p1 = await h.nextPrompt(0);
    assert.match(p1, /A site asks to delegate your stake to a pool/);
    assert.match(p1, new RegExp(`from ${ORIGIN}`));
    assert.match(p1, /Action: Join pool/);
    assert.match(p1, new RegExp(`Staker key: ${CTRL_A.slice(0, 12)}…${CTRL_A.slice(-8)}`));
    assert.match(p1, new RegExp(`Target pool signer: ${POOL_1}`));
    assert.match(p1, /Staked weight: 50 tSEQ/);
    assert.match(p1, /Delegation record: 0\.001 tSEQ/);
    assert.match(p1, /Authorization payment \(to your own staker key\): 0\.001003 tSEQ \(fee: 0\.000002 tSEQ\)/);
    assert.match(p1, /Total network fees \(2 txs\): 0\.000005 tSEQ/);
    assert.match(p1, /Note: delegation counts once confirmed/);
    assert.deepEqual(buildCalls[0], ['delegatestake', [POOL_1, null, CTRL_A]]);
    h.say('no');
    await assert.rejects(() => rejP, (e) => e.code === 'rejected');
    let mark = h.shown().length;
    assert.equal(sendCalls.length, 0);
    assert.deepEqual(dropCalls, [[AUTH_TXID, TXID_1]]);

    // Join approved on "yes": sendbuilt called with exact hexes, full result fields preserved.
    const joinP = h.stack.handle('delegateToPool', { signer: POOL_1 }, h.ctx);
    await h.nextPrompt(mark);
    h.say('yes');
    const joinRes = await joinP;
    mark = h.shown().length;
    assert.deepEqual(joinRes, {
      txid: TXID_1,
      action: 'join',
      poolSigner: POOL_1,
      authorization_txid: AUTH_TXID,
      record_amount: '0.00100000',
      delegated_weight: 5000000000,
      note: 'delegation counts once confirmed',
    });
    assert.deepEqual(sendCalls, [['0200auth', '0200join']]);
    assert.equal(dropCalls.length, 1);

    // Already delegated to POOL_1: rejected before buildonly or prompt.
    rows = [{
      controller: CTRL_A,
      signer: POOL_1,
      delegated: true,
      weight: 5000000000,
      record: { txid: TXID_1, vout: 0, amount: '0.00100000', confirmed: true, changing: false },
    }];
    await assert.rejects(
      () => h.stack.handle('delegateToPool', { signer: POOL_1 }, h.ctx),
      (e) => e.code === 'ALREADY_DELEGATED',
    );
    assert.equal(h.shown().length, mark);

    // Move to POOL_2: shows record after fee, network fee paid from record, pot warning, and executes sendbuilt.
    const moveP = h.stack.handle('delegateToPool', { signer: POOL_2 }, h.ctx);
    const p2 = await h.nextPrompt(mark);
    assert.match(p2, /A site asks to move your stake delegation/);
    assert.match(p2, /Action: Move delegation to a new pool/);
    assert.match(p2, new RegExp(`Staker key: ${CTRL_A.slice(0, 12)}…${CTRL_A.slice(-8)}`));
    assert.match(p2, new RegExp(`Current pool signer: ${POOL_1}`));
    assert.match(p2, new RegExp(`Target pool signer: ${POOL_2}`));
    assert.match(p2, /New delegation record \(after fee\): 0\.000995 tSEQ/);
    assert.match(p2, /Network fee \(paid from record\): 0\.000005 tSEQ/);
    assert.match(p2, /forfeited on move/);
    assert.deepEqual(buildCalls[2], ['delegatestake', [POOL_2, null, CTRL_A]]);
    h.say('y');
    const moveRes = await moveP;
    assert.deepEqual(moveRes, {
      txid: TXID_2,
      action: 'move',
      poolSigner: POOL_2,
      record_amount: '0.00099500',
      delegated_weight: 5000000000,
      note: 'the delegation moves when this confirms',
    });
    assert.deepEqual(sendCalls[1], ['0200move']);
  } finally {
    h.close();
  }
});

test('delegateToPool TOCTOU protection: rejects concurrent requests with STAKING_BUSY and external state changes with STAKING_STATE_CHANGED', async () => {
  let rows = [{ controller: CTRL_A, signer: CTRL_A, delegated: false, weight: 5000000000 }];
  const sendCalls = [];
  const dropCalls = [];

  const h = makeHarness({
    delegations: () => rows,
    onWcall: async (m, params) => {
      if (m === 'buildonly') {
        const [, args] = params;
        return {
          result: { txid: TXID_1, controller: args[2], signer: args[0], record_amount: '0.00100000', delegated_weight: 5000000000 },
          transactions: [{ txid: TXID_1, hex: '0200join', fee: '0.00000300', inputs: [], outputs: [{ n: 0, amount: '0.00100000', kind: 'delegation' }] }],
        };
      }
      if (m === 'sendbuilt') {
        sendCalls.push(params[0]);
        // Simulate wallet state moving to waiting/unconfirmed once first tx is sent.
        rows = [{
          controller: CTRL_A,
          signer: CTRL_A,
          delegated: false,
          weight: 5000000000,
          record: { txid: TXID_1, vout: 0, amount: '0.00100000', confirmed: false, changing: false },
        }];
        return { sent: [TXID_1] };
      }
      if (m === 'dropbuilt') {
        dropCalls.push(params[0]);
        return { dropped: params[0].length };
      }
      return undefined;
    },
  });

  try {
    // 1. Concurrent delegateToPool call rejects immediately with STAKING_BUSY without opening a second prompt.
    const pFirst = h.stack.handle('delegateToPool', { signer: POOL_1 }, h.ctx);
    await h.nextPrompt(0);
    await assert.rejects(
      () => h.stack.handle('delegateToPool', { signer: POOL_2 }, h.ctx),
      (e) => e.code === 'STAKING_BUSY' && /already in progress/.test(e.message),
    );
    h.say('yes');
    const firstRes = await pFirst;
    assert.equal(firstRes.txid, TXID_1);
    // Subsequent call after first completed sees updated pending state -> PENDING_DELEGATION.
    await assert.rejects(
      () => h.stack.handle('delegateToPool', { signer: POOL_2 }, h.ctx),
      (e) => e.code === 'PENDING_DELEGATION',
    );
    assert.equal(sendCalls.length, 1);
    let mark = h.shown().length;

    // 2. External state change while prompt is open: rejected with STAKING_STATE_CHANGED, dropbuilt called, sendbuilt NOT called.
    rows = [{
      controller: CTRL_A,
      signer: POOL_1,
      delegated: true,
      weight: 5000000000,
      record: { txid: TXID_1, vout: 0, amount: '0.00100000', confirmed: true, changing: false },
    }];
    const pExternal = h.stack.handle('delegateToPool', { signer: POOL_2 }, h.ctx);
    await h.nextPrompt(mark);
    // External CLI/Qt changes the delegation record before the user approves.
    rows = [{
      controller: CTRL_A,
      signer: POOL_1,
      delegated: true,
      weight: 5000000000,
      record: { txid: TXID_1, vout: 0, amount: '0.00100000', confirmed: true, changing: true },
    }];
    h.say('yes');
    await assert.rejects(
      () => pExternal,
      (e) => e.code === 'STAKING_STATE_CHANGED' && /nothing was sent/.test(e.message),
    );
    assert.equal(sendCalls.length, 1, 'sendbuilt must not be called after state change');
    assert.deepEqual(dropCalls, [[TXID_1]], 'held build must be dropped on state change');
  } finally {
    h.close();
  }
});

test('undelegatePool always passes explicit controller, uses buildonly/sendbuilt/dropbuilt, detects TOCTOU, and falls back cleanly on -32601', async () => {
  const buildCalls = [];
  const sendCalls = [];
  const dropCalls = [];
  const directLeaveCalls = [];
  let buildOnlySupported = true;
  let rows = [];

  const h = makeHarness({
    delegations: () => rows,
    onWcall: async (m, params) => {
      if (m === 'buildonly') {
        buildCalls.push(params);
        if (!buildOnlySupported) {
          throw Object.assign(new Error('Method not found'), { code: -32601 });
        }
        assert.equal(params[0], 'undelegatestake');
        return {
          result: { txid: TXID_3, amount: '0.00099000', fee: '0.00001000', destination: 'tb1qreturn', reclaimed: [] },
          transactions: [{
            txid: TXID_3,
            hex: '0200leave',
            fee: '0.00001000',
            inputs: [{ txid: TXID_1, vout: 0 }],
            outputs: [{ n: 0, amount: '0.00099000', kind: 'address', address: 'tb1qreturn' }],
          }],
        };
      }
      if (m === 'sendbuilt') {
        sendCalls.push(params[0]);
        return { sent: [TXID_3] };
      }
      if (m === 'dropbuilt') {
        dropCalls.push(params[0]);
        return { dropped: params[0].length };
      }
      if (m === 'undelegatestake') {
        directLeaveCalls.push(params);
        return { txid: TXID_3, amount: '0.00099000', fee: '0.00001000', destination: 'tb1qreturn', reclaimed: [] };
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

    // Single-row confirmed delegation: explicit [CTRL_A] passed to buildonly, real return/fee shown, rejection calls dropbuilt.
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
    assert.match(prompt1, new RegExp(`Staker key: ${CTRL_A.slice(0, 12)}…${CTRL_A.slice(-8)}`));
    assert.match(prompt1, new RegExp(`Current pool signer: ${POOL_1}`));
    assert.match(prompt1, /Returned to wallet: 0\.00099 tSEQ \(tb1qreturn\)/);
    assert.match(prompt1, /Network fee \(paid from record\): 0\.00001 tSEQ/);
    assert.match(prompt1, /forfeits any unclaimed proportional share/i);
    assert.deepEqual(buildCalls[0], ['undelegatestake', [CTRL_A]]);
    h.say('no');
    await assert.rejects(() => rejP, (e) => e.code === 'rejected');
    let mark = h.shown().length;
    assert.equal(sendCalls.length, 0);
    assert.deepEqual(dropCalls, [[TXID_3]]);

    // Approval sends built tx and returns { txid, action: 'leave' }.
    const okP = h.stack.handle('undelegatePool', {}, h.ctx);
    await h.nextPrompt(mark);
    h.say('yes');
    const res = await okP;
    mark = h.shown().length;
    assert.deepEqual(res, { txid: TXID_3, action: 'leave' });
    assert.deepEqual(sendCalls, [['0200leave']]);

    // External state change while leave prompt is open -> STAKING_STATE_CHANGED + dropbuilt.
    const toctouP = h.stack.handle('undelegatePool', {}, h.ctx);
    await h.nextPrompt(mark);
    rows = [];
    h.say('yes');
    await assert.rejects(() => toctouP, (e) => e.code === 'STAKING_STATE_CHANGED');
    mark = h.shown().length;
    assert.equal(sendCalls.length, 1);
    assert.deepEqual(dropCalls[1], [TXID_3]);

    // Older Core without buildonly (-32601): falls back cleanly and STILL passes explicit [CTRL_A].
    buildOnlySupported = false;
    rows = [{
      controller: CTRL_A,
      signer: POOL_1,
      delegated: true,
      weight: 5000000000,
      record: { txid: TXID_1, vout: 0, amount: '0.00100000', confirmed: true, changing: false },
    }];
    const fbP = h.stack.handle('undelegatePool', {}, h.ctx);
    const fbPrompt = await h.nextPrompt(mark);
    assert.match(fbPrompt, /Record value returned \(minus fee\): 0\.001 tSEQ/);
    h.say('yes');
    const fbRes = await fbP;
    assert.deepEqual(fbRes, { txid: TXID_3, action: 'leave' });
    assert.deepEqual(directLeaveCalls, [[CTRL_A]]);
  } finally {
    h.close();
  }
});

test('claimPoolRewards validates on-curve signer and controller, notes v2 reward rounds, requires terminal approval, and converts Core amounts to atoms', async () => {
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
    // Malformed and off-curve signer or controller rejected before any wallet RPC or terminal prompt.
    for (const bad of [undefined, null, '', '04' + '11'.repeat(64), '02' + '11'.repeat(31), POOL_1 + '\n', OFF_CURVE_1, OFF_CURVE_ZERO]) {
      await assert.rejects(
        () => h.stack.handle('claimPoolRewards', { signer: bad }, h.ctx),
        (e) => e.code === 'INVALID_PARAMS' && /signer must be a valid 66-hex-character compressed secp256k1 public key/.test(e.message),
      );
    }
    for (const badCtrl of ['', 'not-a-key', '04' + 'aa'.repeat(64), CTRL_A + '\x1b[2K', 42, OFF_CURVE_1, OFF_CURVE_FF]) {
      await assert.rejects(
        () => h.stack.handle('claimPoolRewards', { signer: POOL_1, controller: badCtrl }, h.ctx),
        (e) => e.code === 'INVALID_PARAMS' && /controller must be a valid 66-hex-character compressed secp256k1 public key/.test(e.message),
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
    assert.match(prompt1, /Delegator controller: wallet default \(v2 reward rounds\)/);
    h.say('no');
    await assert.rejects(() => rejP, (e) => e.code === 'rejected');
    let mark = h.shown().length;
    assert.equal(claimCalls.length, 0);

    // Approval without controller calls claimpoolrewards([signer]) and converts amounts to atoms.
    const ok1P = h.stack.handle('claimPoolRewards', { signer: POOL_1 }, h.ctx);
    await h.nextPrompt(mark);
    h.say('yes');
    const res1 = await ok1P;
    mark = h.shown().length;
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

    // Approval with explicit controller clarifies v2 reward rounds and passes [signer, controller].
    const ok2P = h.stack.handle('claimPoolRewards', { signer: POOL_2, controller: CTRL_A }, h.ctx);
    const prompt2 = await h.nextPrompt(mark);
    assert.match(prompt2, new RegExp(`Pool signer: ${POOL_2}`));
    assert.match(prompt2, new RegExp(`Delegator controller \\(v2 reward rounds\\): ${CTRL_A}`));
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

test('staking RPC errors are mapped to standard codes and never leak raw multi-key lists or internal Core strings', async () => {
  const secretLeak = `this wallet stakes with more than one key, so controller is required. Its staker keys are: ${CTRL_A}, ${CTRL_B}`;
  let mode = 'multikey';
  const h = makeHarness({
    delegations: [],
    onWcall: async (m) => {
      if (m === 'buildonly') {
        if (mode === 'multikey') throw Object.assign(new Error(secretLeak), { code: -8 });
        if (mode === 'nopos') throw Object.assign(new Error('Proof-of-Stake (con_pos) is not enabled on this chain'), { code: -1 });
        if (mode === 'locked') throw Object.assign(new Error('Error: Please enter the wallet passphrase with walletpassphrase first.'), { code: -13 });
        if (mode === 'unexpected') throw new Error('/home/user/.sequentia/wallets/secret.dat corrupted for key ' + CTRL_A);
      }
      return undefined;
    },
  });

  try {
    await assert.rejects(
      () => h.stack.handle('delegateToPool', { signer: POOL_1 }, h.ctx),
      (e) => e.code === 'STAKING_UNAVAILABLE' && !e.message.includes(CTRL_A) && !e.message.includes(CTRL_B),
    );
    mode = 'nopos';
    await assert.rejects(
      () => h.stack.handle('delegateToPool', { signer: POOL_1 }, h.ctx),
      (e) => e.code === 'STAKING_UNAVAILABLE' && /not available/.test(e.message),
    );
    mode = 'locked';
    await assert.rejects(
      () => h.stack.handle('delegateToPool', { signer: POOL_1 }, h.ctx),
      (e) => e.code === 'STAKING_UNAVAILABLE' && /locked/.test(e.message),
    );
    mode = 'unexpected';
    await assert.rejects(
      () => h.stack.handle('delegateToPool', { signer: POOL_1 }, h.ctx),
      (e) => e.code === 'STAKING_UNAVAILABLE' && !e.message.includes('/home/user') && !e.message.includes(CTRL_A),
    );
    assert.equal(h.shown(), '');
  } finally {
    h.close();
  }
});

test('dropActiveBuilds releases in-flight builds on shutdown, malformed buildonly cleans up txids, and partial broadcast errors are preserved', async () => {
  const dropCalls = [];
  let buildMode = 'normal';
  let sendPartial = false;

  const h = makeHarness({
    delegations: [{ controller: CTRL_A, signer: CTRL_A, delegated: false, weight: 5000000000 }],
    onWcall: async (m, params) => {
      if (m === 'buildonly') {
        if (buildMode === 'malformed') {
          return {
            result: { txid: TXID_1 },
            transactions: [
              { txid: AUTH_TXID, hex: '0200auth', fee: '0.00000200', inputs: [], outputs: [] },
              { txid: TXID_1, fee: '0.00000300', inputs: [], outputs: [] }, // missing hex
            ],
          };
        }
        return {
          result: { txid: TXID_1, authorization_txid: AUTH_TXID, controller: CTRL_A, signer: POOL_1, record_amount: '0.00100000' },
          transactions: [
            { txid: AUTH_TXID, hex: '0200auth', fee: '0.00000200', inputs: [], outputs: [] },
            { txid: TXID_1, hex: '0200join', fee: '0.00000300', inputs: [], outputs: [] },
          ],
        };
      }
      if (m === 'sendbuilt') {
        if (sendPartial) {
          throw Object.assign(
            new Error(`1 of 2 transactions were sent (${AUTH_TXID}); transaction ${TXID_1} was not sent: fee-rules /home/secret`),
            { code: -25 },
          );
        }
        return { sent: [AUTH_TXID, TXID_1] };
      }
      if (m === 'dropbuilt') {
        dropCalls.push(params[0]);
        return { dropped: params[0].length };
      }
      return undefined;
    },
  });

  try {
    // 1. Malformed buildonly response still triggers best-effort dropbuilt on its txids before throwing.
    buildMode = 'malformed';
    await assert.rejects(
      () => h.stack.handle('delegateToPool', { signer: POOL_1 }, h.ctx),
      (e) => e.code === 'STAKING_UNAVAILABLE',
    );
    assert.deepEqual(dropCalls, [[AUTH_TXID, TXID_1]]);

    // 2. Shutdown dropActiveBuilds() drops an in-flight build while the approval prompt is waiting.
    buildMode = 'normal';
    const pendingP = h.stack.handle('delegateToPool', { signer: POOL_1 }, h.ctx);
    await h.nextPrompt(0);
    await h.stack.dropActiveBuilds();
    assert.deepEqual(dropCalls[1], [AUTH_TXID, TXID_1]);
    // Calling dropActiveBuilds() again is a no-op once cleared.
    await h.stack.dropActiveBuilds();
    assert.equal(dropCalls.length, 2);
    h.say('no');
    await assert.rejects(() => pendingP, (e) => e.code === 'rejected');
    const mark = h.shown().length;

    // 3. Partial-broadcast sendbuilt refusal preserves the count warning without leaking internal details.
    sendPartial = true;
    const partialP = h.stack.handle('delegateToPool', { signer: POOL_1 }, h.ctx);
    await h.nextPrompt(mark);
    h.say('yes');
    await assert.rejects(
      () => partialP,
      (e) => e.code === 'STAKING_STATE_CHANGED'
        && /1 of 2 staking transactions were already broadcast/.test(e.message)
        && !e.message.includes('/home/secret'),
    );
  } finally {
    h.close();
  }
});
