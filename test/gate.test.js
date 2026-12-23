import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, readdirSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { connect } from '../demo/client.js';
import { Store } from '../src/index.js';

const SERVER = createRequire(import.meta.url).resolve('@iqidis/blackboard-mcp');
const CLI = fileURLToPath(new URL('../bin/warrant.js', import.meta.url));

function setup() {
  const dir = mkdtempSync(join(tmpdir(), 'warrant-gate-'));
  const store = Store.init(join(dir, '.warrant'));
  return {
    store,
    open: (name) => connect('node', [CLI, 'gate', '--agent', name, '--dir', store.dir, '--', 'node', SERVER], { CLAUDE_PROJECT_DIR: dir, BLACKBOARD_MCP_OUTPUT: 'json' }),
    board: () => { const r = join(dir, '.blackboard'); return JSON.parse(readFileSync(join(r, readdirSync(r)[0], 'state.json'), 'utf8')); },
  };
}

test('an agent only sees the tools it holds', async () => {
  const t = setup(); t.store.grant('reader', { tools: ['bb_get_state', 'bb_list'] });
  const c = await t.open('reader');
  assert.deepEqual((await c.tools()).sort(), ['bb_get_state', 'bb_list', 'warrant_show']);
  assert.ok((await c.call('bb_create', { task: 'x' })).refused);
  await c.close();
});

test('the author on the blackboard is the verified agent, whatever it claims', async () => {
  const t = setup(); t.store.grant('one', { tools: ['bb_*'] }); t.store.grant('two', { tools: ['bb_*'] });
  const one = await t.open('one'); await one.call('bb_create', { task: 'x' }); const id = t.board().id;
  await one.call('bb_add_entries', { blackboard_id: id, worker_id: 'boss', entries: [{ content: 'A' }] }); await one.close();
  assert.equal(t.board().entries[0].created_by, 'one');
  const two = await t.open('two');
  for (const entries of [[{ content: 'B', supersedes_entries: ['e1'] }], JSON.stringify([{ content: 'B', supersedes_entries: ['e1'] }])]) {
    const r = await two.call('bb_add_entries', { blackboard_id: id, worker_id: 'one', entries });
    assert.ok(r.refused); assert.match(r.text, /OVERRULES_OTHERS/);
  }
  assert.match((await two.call('bb_add_entries', { blackboard_id: id, entries: [{ content: 'B', supersedes_entries: ['e99'] }] })).text, /CANNOT_VERIFY/);
  await two.close();
  assert.equal(t.board().entries.length, 1); assert.equal(t.board().entries[0].status, 'active');
});

test('an agent can overrule itself, and a granted reviewer can overrule others', async () => {
  const t = setup(); t.store.grant('one', { tools: ['bb_*'] }); t.store.grant('judge', { tools: ['bb_*'], overrule: 'any' });
  const one = await t.open('one'); await one.call('bb_create', { task: 'x' }); const id = t.board().id;
  await one.call('bb_add_entries', { blackboard_id: id, entries: [{ content: 'A' }] });
  assert.ok(!(await one.call('bb_add_entries', { blackboard_id: id, entries: [{ content: 'A2', supersedes_entries: ['e1'] }] })).refused); await one.close();
  const judge = await t.open('judge');
  assert.ok(!(await judge.call('bb_add_entries', { blackboard_id: id, entries: [{ content: 'J', supersedes_entries: ['e2'] }] })).refused); await judge.close();
  assert.deepEqual(t.board().entries.map((e) => e.status), ['superseded', 'superseded', 'active']);
});

test('delegation through the gate narrows, and only where depth allows it', async () => {
  const t = setup(); t.store.grant('lead', { tools: ['bb_*'], depth: 1, maxCalls: 5 });
  const lead = await t.open('lead');
  assert.ok((await lead.call('warrant_delegate', { subject: 'x', tools: ['*'] })).refused);
  assert.equal(t.store.events().at(-1).code, 'WIDENS', 'the refused delegation is on the ledger');
  assert.ok(!(await lead.call('warrant_delegate', { subject: 'helper', tools: ['bb_list'] })).refused); await lead.close();
  const helper = await t.open('helper');
  assert.ok(!(await helper.tools()).includes('warrant_delegate'));
  assert.ok((await helper.call('warrant_delegate', { subject: 'y', tools: ['bb_list'] })).refused); await helper.close();
  assert.ok(t.store.audit().ok);
});
