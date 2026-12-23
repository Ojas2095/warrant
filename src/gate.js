import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { overruleCheck, stampIdentity } from './blackboard.js';
import { matches, WarrantError } from './warrant.js';

const DELEGATE = {
  name: 'warrant_delegate',
  description: 'Give a sub-agent a narrower warrant than your own. Refused if it is broader in any way.',
  inputSchema: {
    type: 'object',
    properties: {
      subject: { type: 'string', description: 'Name of the sub-agent' },
      tools: { type: 'array', items: { type: 'string' }, description: 'Tools it may call' },
      overrule: { type: 'string', enum: ['own', 'any'] },
      maxCalls: { type: 'integer' },
      limits: { type: 'object', additionalProperties: { type: 'number' } },
      expiresAt: { type: 'string', description: 'ISO date' },
      depth: { type: 'integer', description: 'How many further levels it may delegate' },
    },
    required: ['subject', 'tools'],
  },
};
const SHOW = { name: 'warrant_show', description: 'Show what you are allowed to do and who allowed it.', inputSchema: { type: 'object', properties: {} } };

// Sits between one agent and one MCP server (stdio, one JSON-RPC message per line).
export function runGate({ store, agent, command, args, input = process.stdin, output = process.stdout, projectDir = process.env.CLAUDE_PROJECT_DIR || process.cwd() }) {
  const bundle = store.agent(agent);
  const scope = bundle.chain.at(-1).body.scope;
  const child = spawn(command, args, { stdio: ['pipe', 'pipe', 'inherit'], shell: process.platform === 'win32' });
  const listRequests = new Set();
  const send = (msg) => output.write(`${JSON.stringify(msg)}\n`);
  const reply = (id, text, isError = false) => { if (id !== undefined) send({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text }], isError } }); };

  const ownTool = (id, name, input_) => {
    if (name === 'warrant_show') return reply(id, JSON.stringify({ agent, scope, chain: ['root', ...bundle.chain.map((w) => w.body.subject)] }, null, 2));
    const { subject, ...wanted } = input_;
    try {
      const child_ = store.grant(subject, { expiresAt: scope.expiresAt, maxCalls: scope.maxCalls, limits: scope.limits, ...wanted }, bundle);
      return reply(id, `Granted. Start the sub-agent's server with: warrant gate --agent ${child_.subject} -- <server command>`);
    } catch (err) {
      if (!(err instanceof WarrantError)) throw err;
      store.recordRefusal(bundle, name, input_, err);
      return reply(id, `Refused by Warrant (${err.code}): ${err.message}`, true);
    }
  };

  const fromAgent = (msg) => {
    if (msg?.method === 'tools/list' && msg.id !== undefined) listRequests.add(msg.id);
    if (msg?.method !== 'tools/call') return child.stdin.write(`${JSON.stringify(msg)}\n`);
    const name = String(msg.params?.name ?? '');
    const given = msg.params?.arguments ?? {};
    if (name === 'warrant_show' || name === 'warrant_delegate') return ownTool(msg.id, name, given);
    const stamped = stampIdentity(name, given, agent);
    const verdict = store.authorise(bundle, name, stamped, overruleCheck(projectDir, name, stamped, agent));
    if (!verdict.allowed) return reply(msg.id, `Refused by Warrant (${verdict.code}): ${verdict.reason}`, true);
    return child.stdin.write(`${JSON.stringify({ ...msg, params: { ...msg.params, arguments: stamped } })}\n`);
  };

  createInterface({ input }).on('line', (line) => {
    if (!line.trim()) return;
    let msg;
    try { msg = JSON.parse(line); } catch { return send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }); }
    // Batches are not part of MCP's current stdio transport, and passing one through unread would skip the check.
    if (Array.isArray(msg)) return send({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Batches are not accepted' } });
    try { fromAgent(msg); } catch (err) {
      // Anything unexpected blocks the call rather than letting it through.
      process.stderr.write(`warrant: ${err.stack}\n`);
      reply(msg?.id, 'Refused by Warrant (INTERNAL): the check could not be completed', true);
    }
  }).on('close', () => child.stdin.end());

  createInterface({ input: child.stdout }).on('line', (line) => {
    let msg;
    try { msg = JSON.parse(line); } catch { return; }
    if (msg.id !== undefined && listRequests.delete(msg.id) && msg.result?.tools) {
      msg.result.tools = [...msg.result.tools.filter((t) => scope.tools.some((p) => matches(p, t.name))), SHOW, ...(scope.depth > 0 ? [DELEGATE] : [])];
    }
    send(msg);
  });
  child.on('error', (err) => { process.stderr.write(`warrant: could not start the server: ${err.message}\n`); process.exitCode = 1; });
  return new Promise((resolve) => child.on('close', resolve));
}
