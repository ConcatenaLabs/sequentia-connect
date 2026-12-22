// Approval in the terminal the daemon runs in. Every connect from a new site and every
// request that signs, pays or places something is shown here, whole, and waits for its
// owner to type "yes". One request is shown at a time; anything but "yes" (or "y")
// refuses it, and so does silence for `timeoutMs`. Nothing is signed before the answer.
import readline from 'node:readline';

const ANSI_SEQUENCES = /\x1b\][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?|\x9d[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[\s\S]*?(?:\x1b\\|\x9c|$)|(?:\x1b\[|\x9b)[\x30-\x3f]*[\x20-\x2f]*[\x40-\x7e]?|\x1b[\x20-\x2f]*[\x30-\x7e]?/g;

// Strips terminal escape sequences, C0/C1 controls, line breaks and bidirectional
// formatting characters from strings before they reach the approval terminal.
export function cleanTerminalText(value) {
  return String(value ?? '')
    .replace(ANSI_SEQUENCES, '')
    .replace(/[\r\n\t\v\f\u0085\u2028\u2029]+/g, ' ')
    .replace(/[\p{Cc}\p{Cf}\p{Cs}]+/gu, '');
}

export function terminalApprover({ input = process.stdin, output = process.stderr, timeoutMs = 5 * 60_000 } = {}) {
  const rl = readline.createInterface({ input, terminal: false });
  const lines = [];
  let waiter = null;
  rl.on('line', (l) => { if (waiter) { const w = waiter; waiter = null; w(l); } else lines.push(l); });
  let chain = Promise.resolve();

  function ask({ title, origin, lines: body = [] }) {
    const run = async () => {
      lines.length = 0;   // a line typed before the question is not its answer
      const bar = '─'.repeat(64);
      const safeTitle = cleanTerminalText(title);
      const safeOrigin = cleanTerminalText(origin);
      const safeBody = body.map((l) => '  ' + cleanTerminalText(l)).join('\n');
      output.write(`\n${bar}\n${safeTitle}\n  from ${safeOrigin}\n${safeBody}\n${bar}\nApprove? Type yes or no: `);
      const answer = await new Promise((resolve) => {
        const t = setTimeout(() => { waiter = null; resolve(null); }, timeoutMs);
        waiter = (l) => { clearTimeout(t); resolve(l); };
      });
      const ok = answer != null && /^(y|yes)$/i.test(answer.trim());
      output.write(answer == null ? '\n(no answer: refused)\n' : ok ? 'approved\n' : 'refused\n');
      return ok;
    };
    const p = chain.then(run, run);
    chain = p.catch(() => {});
    return p;
  }
  return { ask, close: () => rl.close() };
}

export class Rejected extends Error {
  constructor() { super('the user rejected the request'); this.code = 'rejected'; }
}
