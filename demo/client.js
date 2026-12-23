import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';

// A very small MCP client, enough to act as one agent.
export async function connect(command, args, env) {
  const child = spawn(command, args, { stdio: ['pipe', 'pipe', 'inherit'], env: { ...process.env, ...env } });
  const waiting = new Map();
  let next = 0;
  createInterface({ input: child.stdout }).on('line', (line) => { const m = JSON.parse(line); waiting.get(m.id)?.(m); waiting.delete(m.id); });
  const write = (m) => child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', ...m })}\n`);
  const request = (method, params = {}) => new Promise((resolve, reject) => {
    const id = ++next;
    const timer = setTimeout(() => reject(new Error(`${method} timed out`)), 20000);
    waiting.set(id, (m) => { clearTimeout(timer); resolve(m); });
    write({ id, method, params });
  });
  await request('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'demo', version: '1' } });
  write({ method: 'notifications/initialized' });
  return {
    tools: async () => (await request('tools/list')).result.tools.map((t) => t.name),
    call: async (name, args_ = {}) => {
      const { result, error } = await request('tools/call', { name, arguments: args_ });
      return { refused: Boolean(error || result.isError), text: error?.message ?? result.content[0].text };
    },
    close: () => new Promise((r) => { child.on('close', r); child.stdin.end(); }),
  };
}
