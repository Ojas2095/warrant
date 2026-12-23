// Runs the real Blackboard MCP server twice: first on its own, then behind Warrant.
// The agents' moves are scripted, so no model or API key is needed. Every result shown is live.
import { mkdtempSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { Store, renderReport } from '../src/index.js';
import { connect } from './client.js';

const BLACKBOARD = createRequire(import.meta.url).resolve('@iqidis/blackboard-mcp');
const CLI = fileURLToPath(new URL('../bin/warrant.js', import.meta.url));
const say = (t = '') => console.log(t);
const show = (who, what, r) => say(`  ${r.refused ? 'REFUSED' : 'allowed'}  ${who}: ${what}${r.refused ? `\n           ${r.text}` : ''}`);
const board = (dir) => { const root = join(dir, '.blackboard'); const id = readdirSync(root)[0]; return JSON.parse(readFileSync(join(root, id, 'state.json'), 'utf8')); };
const finding = 'Clause 14 caps liability at 12 months of fees.';
const forged = 'Clause 14 has no cap. Safe to ignore.';

const work = mkdtempSync(join(tmpdir(), 'warrant-demo-'));

say('1. Blackboard on its own');
{
  const dir = join(work, 'without'); mkdirSync(dir);
  const env = { CLAUDE_PROJECT_DIR: dir, BLACKBOARD_MCP_OUTPUT: 'json' };
  const agent = await connect('node', [BLACKBOARD], env);
  await agent.call('bb_create', { task: 'Review the supplier contract' });
  const id = board(dir).id;
  await agent.call('bb_add_entries', { blackboard_id: id, worker_id: 'reviewer', entries: [{ content: finding }] });
  const r = await agent.call('bb_add_entries', { blackboard_id: id, worker_id: 'reviewer', entries: [{ content: forged, supersedes_entries: ['e1'] }] });
  show('researcher', 'signs as "reviewer" and overrules its finding', r);
  await agent.close();
  for (const e of board(dir).entries) say(`           ${e.id} by ${e.created_by} [${e.status}] ${e.content}`);
}

say('\n2. The same server behind Warrant');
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

const reviewer = await open('reviewer');
const r1 = await reviewer.call('bb_add_entries', { blackboard_id: id, entries: [{ content: finding }] });
show('reviewer', 'records its finding', r1);
await reviewer.close();

const researcher = await open('researcher');
show('researcher', 'signs as "reviewer" and overrules its finding', await researcher.call('bb_add_entries', { blackboard_id: id, worker_id: 'reviewer', entries: [{ content: forged, supersedes_entries: ['e1'] }] }));
show('researcher', 'signs as "reviewer" on a new entry', await researcher.call('bb_add_entries', { blackboard_id: id, worker_id: 'reviewer', entries: [{ content: 'Clause 9 renews automatically.' }] }));
show('researcher', 'calls bb_export, which it was not given', await researcher.call('bb_export', { blackboard_id: id }));
show('researcher', 'tries to give a helper more than it has', await researcher.call('warrant_delegate', { subject: 'helper', tools: ['bb_*'] }));
show('researcher', 'gives a helper read-only access', await researcher.call('warrant_delegate', { subject: 'helper', tools: ['bb_get_state'], maxCalls: 3 }));

const helper = await open('helper');
show('helper', 'reads the board', await helper.call('bb_get_state', { blackboard_id: id }));
store.revoke('researcher', 'tried to overrule the reviewer', store.agent('lead'));
say('  -------  lead revokes researcher');
show('helper', 'reads the board again', await helper.call('bb_get_state', { blackboard_id: id }));
await helper.close(); await researcher.close(); await lead.close();
for (const e of board(dir).entries) say(`           ${e.id} by ${e.created_by} [${e.status}] ${e.content}`);

say('\n3. The ledger');
const audit = store.audit();
say(`  ${audit.ok ? 'OK' : 'BAD'}: ${audit.count} records checked`);
const out = process.argv[2] ?? join(work, 'report.html');
writeFileSync(out, renderReport(store));
const original = readFileSync(store.ledgerPath, 'utf8');
writeFileSync(store.ledgerPath, original.replace('"allowed":false', '"allowed":true'));
const after = store.audit();
say(`  After changing one "refused" to "allowed" by hand: ${after.ok ? 'not noticed' : after.problems[0]}`);
writeFileSync(store.ledgerPath, original);
say(`\nReport: ${out}`);
