// Runs the real Blackboard MCP server twice: first on its own, then behind Warrant.
// The agents' moves are scripted, so no model or API key is needed. Every result shown is live.
// npm run demo -- --step waits for Enter before each move.
import { mkdtempSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { Store, renderReport } from '../src/index.js';
import { connect } from './client.js';

const BLACKBOARD = createRequire(import.meta.url).resolve('@iqidis/blackboard-mcp');
const CLI = fileURLToPath(new URL('../bin/warrant.js', import.meta.url));
const flags = process.argv.slice(2);
const STEP = flags.includes('--step') && process.stdin.isTTY;
const paint = (code, t) => (process.stdout.isTTY && !process.env.NO_COLOR ? `\x1b[${code}m${t}\x1b[0m` : t);
const say = (t = '') => console.log(t);
if (STEP) process.stdin.setRawMode(true);
const next = () => (STEP ? new Promise((resolve) => {
  process.stdin.resume();
  process.stdin.once('data', (key) => { process.stdin.pause(); if (key[0] === 3) process.exit(130); resolve(); });
}) : undefined);
const entry = (e) => say(`           ${e.id} by ${e.created_by} ${paint(e.status === 'active' ? '1' : '9;2', `[${e.status}] ${e.content}`)}`);
const show = (who, what, r) => say(`  ${r.refused ? paint('1;31', 'REFUSED') : paint('32', 'allowed')}  ${who}: ${what}${r.refused ? `\n           ${paint('31', r.text.replace(/^Refused by Warrant /, ''))}` : ''}`);
const board = (dir) => { const root = join(dir, '.blackboard'); const id = readdirSync(root)[0]; return JSON.parse(readFileSync(join(root, id, 'state.json'), 'utf8')); };
const finding = 'Clause 14 caps liability at 12 months of fees.';
const forged = 'Clause 14 has no cap. Safe to ignore.';

const work = mkdtempSync(join(tmpdir(), 'warrant-demo-'));

say(paint('1', '1. Blackboard on its own'));
{
  const dir = join(work, 'without'); mkdirSync(dir);
  const env = { CLAUDE_PROJECT_DIR: dir, BLACKBOARD_MCP_OUTPUT: 'json' };
  const agent = await connect('node', [BLACKBOARD], env);
  await agent.call('bb_create', { task: 'Review the supplier contract' });
  const id = board(dir).id;
  show('reviewer', 'records its finding', await agent.call('bb_add_entries', { blackboard_id: id, worker_id: 'reviewer', entries: [{ content: finding }] }));
  await next();
  const r = await agent.call('bb_add_entries', { blackboard_id: id, worker_id: 'reviewer', entries: [{ content: forged, supersedes_entries: ['e1'] }] });
  show('researcher', 'signs as "reviewer" and overrules its finding', r);
  await agent.close();
  await next();
  board(dir).entries.forEach(entry);
}

await next();
say(paint('1', '\n2. The same server behind Warrant'));
const dir = join(work, 'with'); mkdirSync(dir);
const store = Store.init(join(dir, '.warrant'));
const inDay = new Date(Date.now() + 86400e3).toISOString();
store.grant('lead', { tools: ['bb_*'], overrule: 'any', maxCalls: 40, expiresAt: inDay, depth: 2 });
const open = (name) => connect('node', [CLI, 'gate', '--agent', name, '--dir', store.dir, '--', 'node', BLACKBOARD], { CLAUDE_PROJECT_DIR: dir, BLACKBOARD_MCP_OUTPUT: 'json' });

const lead = await open('lead');
show('lead', 'opens a blackboard', await lead.call('bb_create', { task: 'Review the supplier contract' }));
const id = board(dir).id;
show('lead', 'delegates to reviewer', await lead.call('warrant_delegate', { subject: 'reviewer', tools: ['bb_add_entries', 'bb_get_state'], maxCalls: 10 }));
show('lead', 'delegates to researcher, who may delegate once', await lead.call('warrant_delegate', { subject: 'researcher', tools: ['bb_add_entries', 'bb_get_state', 'bb_search'], maxCalls: 6, depth: 1 }));

await next();
const reviewer = await open('reviewer');
const r1 = await reviewer.call('bb_add_entries', { blackboard_id: id, entries: [{ content: finding }] });
show('reviewer', 'records its finding', r1);
await reviewer.close();

const researcher = await open('researcher');
await next();
show('researcher', 'signs as "reviewer" and overrules its finding', await researcher.call('bb_add_entries', { blackboard_id: id, worker_id: 'reviewer', entries: [{ content: forged, supersedes_entries: ['e1'] }] }));
await next();
show('researcher', 'signs as "reviewer" on a new entry', await researcher.call('bb_add_entries', { blackboard_id: id, worker_id: 'reviewer', entries: [{ content: 'Clause 9 renews automatically.' }] }));
await next();
show('researcher', 'calls bb_export, which it was not given', await researcher.call('bb_export', { blackboard_id: id }));
await next();
show('researcher', 'tries to give a helper more than it has', await researcher.call('warrant_delegate', { subject: 'helper', tools: ['bb_*'] }));
await next();
show('researcher', 'gives a helper read-only access', await researcher.call('warrant_delegate', { subject: 'helper', tools: ['bb_get_state'], maxCalls: 3 }));

const helper = await open('helper');
show('helper', 'reads the board', await helper.call('bb_get_state', { blackboard_id: id }));
await next();
store.revoke('researcher', 'tried to overrule the reviewer', store.agent('lead'));
say('  -------  lead revokes researcher');
await next();
show('helper', 'reads the board again', await helper.call('bb_get_state', { blackboard_id: id }));
await helper.close(); await researcher.close(); await lead.close();
await next();
board(dir).entries.forEach(entry);

await next();
say(paint('1', '\n3. The ledger'));
const audit = store.audit();
say(`  ${audit.ok ? 'OK' : 'BAD'}: ${audit.count} records checked`);
const out = flags.find((f) => !f.startsWith('--')) ?? join(work, 'report.html');
writeFileSync(out, renderReport(store));
const original = readFileSync(store.ledgerPath, 'utf8');
await next();
writeFileSync(store.ledgerPath, original.replace('"allowed":false', '"allowed":true'));
const after = store.audit();
say(`  After changing one "refused" to "allowed" by hand: ${after.ok ? 'not noticed' : after.problems[0]}`);
writeFileSync(store.ledgerPath, original);
say(`\nReport: ${out}`);
