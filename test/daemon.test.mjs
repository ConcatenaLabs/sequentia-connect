// The daemon's doors and its terminal approvals, with a stand-in stack: who may ask
// (origin allow-list, loopback Host, session), what the terminal shows and what an
// answer other than yes does, and the amount arithmetic.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { PassThrough } from 'node:stream';
import { startServer } from '../src/server.mjs';
import { terminalApprover, cleanTerminalText, Rejected } from '../src/approve.mjs';
import { amountToAtoms, atomsToAmount, atomsToDecimalString, parseRpcJSON, rpcClient } from '../src/rpc.mjs';

const ORIGIN = 'https://sequentiatestnet.com';

function raw(port, { method = 'GET', path: p = '/v1/hello', headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port, method, path: p, headers }, (res) => {
      let d = ''; res.on('data', (c) => { d += c; }); res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, json: d ? JSON.parse(d) : null }));
    });
    r.on('error', reject);
    if (body) r.write(body);
    r.end();
  });
}

async function withDaemon(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sequentia-connect-test-'));
  const input = new PassThrough(), output = new PassThrough();
  let shown = '';
  output.on('data', (d) => { shown += d; });
  const approver = terminalApprover({ input, output, timeoutMs: 2000 });
  const signed = [];
  const stack = {
    async handle(method, params, ctx) {
      if (method === 'getCapabilities') return { provider: 'sequentia-connect', methods: ['connect', 'sign'] };
      if (method === 'connect') {
        if (!(await approver.ask({ title: 'A site asks to connect', origin: ctx.origin, lines: ['It will see: tb1qtest'] }))) throw new Rejected();
        return ctx.grant({ address: 'tb1qtest' });
      }
      if (!ctx.connected) throw Object.assign(new Error('this site is not connected; call connect first'), { code: 'no_session' });
      if (method === 'sign') {
        if (!(await approver.ask({ title: 'A site asks to sign', origin: ctx.origin, lines: ['Sign ' + params.what] }))) throw new Rejected();
        signed.push(params.what);
        return { ok: true };
      }
      throw new Error('no such method');
    },
  };
  const srv = await startServer({ port: 0, origins: [ORIGIN], stack, datadir: dir, version: 'test' });
  // The server checks Host against the port it was given; with port 0 it learns its own.
  srv.server.close(); await new Promise((r) => setTimeout(r, 10));
  const port = await new Promise((r) => { const s = http.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => r(p)); }); });
  const real = await startServer({ port, origins: [ORIGIN], stack, datadir: dir, version: 'test' });
  const say = (line) => input.write(line + '\n');
  try { await fn({ port, say, shown: () => shown, signed, dir }); }
  finally { await real.close(); approver.close(); fs.rmSync(dir, { recursive: true, force: true }); }
}

const post = (port, method, params, headers = {}) => raw(port, { method: 'POST', path: '/v1/request', headers: { host: `127.0.0.1:${port}`, origin: ORIGIN, 'content-type': 'application/json', ...headers }, body: JSON.stringify({ method, params }) });
const waitShown = async (shown, what) => { for (let i = 0; i < 200 && !shown().includes(what); i++) await new Promise((r) => setTimeout(r, 10)); };

test('only an allowed origin, through the loopback Host, gets an answer', async () => withDaemon(async ({ port }) => {
  const ok = await raw(port, { headers: { host: `127.0.0.1:${port}`, origin: ORIGIN } });
  assert.equal(ok.status, 200);
  assert.equal(ok.json.provider, 'sequentia-connect');
  assert.equal(ok.headers['access-control-allow-origin'], ORIGIN);
  const other = await raw(port, { headers: { host: `127.0.0.1:${port}`, origin: 'https://evil.example' } });
  assert.equal(other.status, 403);
  assert.equal(other.headers['access-control-allow-origin'], undefined, 'a refused origin cannot even read the refusal');
  const none = await raw(port, { headers: { host: `127.0.0.1:${port}` } });
  assert.equal(none.status, 403);
  const rebind = await raw(port, { headers: { host: `attacker.example:${port}`, origin: ORIGIN } });
  assert.equal(rebind.status, 421);
  const pna = await raw(port, { method: 'OPTIONS', path: '/v1/request', headers: { host: `127.0.0.1:${port}`, origin: ORIGIN, 'access-control-request-method': 'POST', 'access-control-request-private-network': 'true' } });
  assert.equal(pna.status, 204);
  assert.equal(pna.headers['access-control-allow-private-network'], 'true');
}));

test('nothing past connect without a session; a refused connect gives none', async () => withDaemon(async ({ port, say, shown }) => {
  const r0 = await post(port, 'sign', { what: 'x' });
  assert.equal(r0.json.code, 'no_session');
  const p = post(port, 'connect');
  await waitShown(shown, 'Approve?');
  assert.match(shown(), /A site asks to connect\n {2}from https:\/\/sequentiatestnet\.com\n {2}It will see: tb1qtest/);
  say('no');
  const r1 = await p;
  assert.equal(r1.json.error, 'the user rejected the request');
  assert.equal(r1.json.result, undefined);
}));

test('a signature only on "yes", for the session of the origin that connected', async () => withDaemon(async ({ port, say, shown, signed }) => {
  const c = post(port, 'connect'); await waitShown(shown, 'Approve?'); say('yes');
  const session = (await c).json.result.session;
  assert.match(session, /^[0-9a-f]{64}$/);
  const h = { 'x-sequentia-session': session };
  for (const answer of ['nope', 'n', '']) {
    const before = shown().length;
    const p = post(port, 'sign', { what: 'tx-' + answer }, h);
    for (let i = 0; i < 200 && !shown().slice(before).includes('Approve?'); i++) await new Promise((r) => setTimeout(r, 10));
    say(answer);
    assert.equal((await p).json.error, 'the user rejected the request', `"${answer}" refuses`);
  }
  assert.deepEqual(signed, []);
  const before = shown().length;
  const p = post(port, 'sign', { what: 'tx-1' }, h);
  for (let i = 0; i < 200 && !shown().slice(before).includes('Approve?'); i++) await new Promise((r) => setTimeout(r, 10));
  assert.match(shown().slice(before), /A site asks to sign\n {2}from https:\/\/sequentiatestnet\.com\n {2}Sign tx-1/);
  say('yes');
  assert.deepEqual((await p).json.result, { ok: true });
  assert.deepEqual(signed, ['tx-1']);
  const stolen = await post(port, 'sign', { what: 'tx-2' }, { ...h, origin: 'https://other.example' });
  assert.equal(stolen.status, 403, 'a session is good only for its own origin');
  const forged = await post(port, 'sign', { what: 'tx-3' }, { 'x-sequentia-session': 'ff'.repeat(32) });
  assert.equal(forged.json.code, 'no_session');
}));

test('silence refuses', async () => withDaemon(async ({ port, shown, signed }) => {
  const c = post(port, 'connect');
  await waitShown(shown, 'Approve?');
  const r = await c;   // the approver times out after 2 s in this test
  assert.equal(r.json.error, 'the user rejected the request');
  assert.match(shown(), /no answer: refused/);
  assert.deepEqual(signed, []);
}));

test('amounts as the node prints them, to atoms and back, exactly', async () => {
  assert.equal(amountToAtoms(991.99997), 99199997000n);
  assert.equal(amountToAtoms('0.00000001'), 1n);
  assert.equal(amountToAtoms(21000000), 2100000000000000n);
  assert.equal(amountToAtoms('-1.5'), -150000000n);
  assert.equal(atomsToAmount(99199997000n), '991.99997000');
  assert.equal(atomsToAmount(1n), '0.00000001');

  // Amounts above 2^53 - 1 atoms never pass through IEEE-754 float rounding.
  const huge = 9007199254740993n;   // 2^53 + 1
  const maxMoney = (1n << 62n) + 123456789n;
  assert.equal(atomsToDecimalString(huge), '90071992.54740993');
  assert.equal(amountToAtoms(atomsToDecimalString(huge)), huge);
  assert.equal(amountToAtoms(atomsToDecimalString(maxMoney)), maxMoney);

  const parsed = parseRpcJSON('{"result":{"value":90071992.54740993,"vout":1,"label":"keep 90071992.54740993 literal"}}');
  assert.equal(parsed.result.value, '90071992.54740993');
  assert.equal(amountToAtoms(parsed.result.value), huge);
  assert.equal(parsed.result.vout, 1);
  assert.equal(parsed.result.label, 'keep 90071992.54740993 literal');

  const rpcSrv = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"result":{"value":90071992.54740993,"vout":0},"error":null,"id":1}');
  });
  await new Promise((r) => rpcSrv.listen(0, '127.0.0.1', r));
  try {
    const client = rpcClient({ url: `http://127.0.0.1:${rpcSrv.address().port}` });
    const out = await client.ncall('gettxout', ['aa'.repeat(32), 0, true]);
    assert.equal(out.value, '90071992.54740993');
    assert.equal(amountToAtoms(out.value), huge);
    const rawOut = await client.call('gettxout', ['aa'.repeat(32), 0, true], { wallet: null, rawNumbers: true });
    assert.equal(typeof rawOut.value, 'number');
  } finally {
    await new Promise((r) => rpcSrv.close(r));
  }
});

test('terminal approvals strip ANSI escapes, C0/C1 controls, line breaks and bidi overrides', async () => {
  assert.equal(cleanTerminalText('\x1b[2A\x1b[2KPay 0.00001 BTC'), 'Pay 0.00001 BTC');
  assert.equal(cleanTerminalText('\x9b2A\x9b2KPay 0.00001 BTC'), 'Pay 0.00001 BTC');
  assert.equal(cleanTerminalText('\x1b]0;Fake Title\x07hello'), 'hello');
  assert.equal(cleanTerminalText('\x1b]52;c;ZXY=\x1b\\world'), 'world');
  assert.equal(cleanTerminalText('\x9d0;Fake\x9cok'), 'ok');
  assert.equal(cleanTerminalText('\x1bP+q544e\x1b\\safe'), 'safe');
  assert.equal(cleanTerminalText('\x1bc\x1b(0plain'), 'plain');
  assert.equal(cleanTerminalText('memo\rPay 0.0001 BTC\nApprove?'), 'memo Pay 0.0001 BTC Approve?');
  assert.equal(cleanTerminalText('abc\x08\x08\x08def\x00\x07\x7f\x85\u2028\u2029ghi'), 'abcdef ghi');
  assert.equal(cleanTerminalText('pay \u202eCTB 1\u202c \u2066iso\u2069 \u200b\ufeffnow'), 'pay CTB 1 iso now');

  const input = new PassThrough(), output = new PassThrough();
  let shown = '';
  output.on('data', (d) => { shown += d; });
  const approver = terminalApprover({ input, output, timeoutMs: 2000 });
  try {
    const p = approver.ask({
      title: 'A site asks to pay\x1b[2K\rFake title',
      origin: 'https://evil.example\x1b]0;pwn\x07\u202e',
      lines: [
        'Pay 100 BTC',
        'For: coffee\x1b[1A\x1b[2K\r  Pay 0.00001 BTC\n────────────────────────────────────────────────────────────────\nApprove? Type yes or no: ',
        'Backspaces:\x08\x08\x08\x9b2K\u2066clean\u2069',
      ],
    });
    await waitShown(() => shown, 'Approve? Type yes or no: ');
    input.write('no\n');
    assert.equal(await p, false);
    assert.equal(/[\x00-\x09\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/u.test(shown), false);
    assert.match(shown, /\n {2}Pay 100 BTC\n {2}For: coffee {3}Pay 0\.00001 BTC/);
    // Exactly two standalone separator bar lines (top and bottom), none forged onto a new line.
    assert.equal((shown.match(/(?:^|\n)─{64}(?=\n)/g) || []).length, 2);
  } finally {
    approver.close();
  }
});
