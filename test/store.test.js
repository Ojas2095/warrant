import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { promisify } from 'node:util';
import { Store, renderReport } from '../src/index.js';

const fresh = () => Store.init(join(mkdtempSync(join(tmpdir(), 'warrant-')), 'w'));
const code = (c) => (err) => err.code === c;

test('a budget is shared by everyone below it, and refusals do not spend it', () => {
  const s = fresh();
  const a = s.grant('a', { tools: ['read'], maxCalls: 3, depth: 1 });
  const b = s.grant('b', { tools: ['read'], maxCalls: 3 }, a); const c = s.grant('c', { tools: ['read'], maxCalls: 3 }, a);
  assert.equal(s.authorise(b, 'write', {}).code, 'TOOL_NOT_GRANTED');
  assert.ok(s.authorise(b, 'read', {}).allowed); assert.ok(s.authorise(c, 'read', {}).allowed); assert.ok(s.authorise(a, 'read', {}).allowed);
  assert.equal(s.authorise(c, 'read', {}).code, 'BUDGET_SPENT');
});

test('revoking an agent stops everyone below it but nobody beside it', () => {
  const s = fresh();
  const a = s.grant('a', { tools: ['read'], depth: 2 }); const b = s.grant('b', { tools: ['read'], depth: 1 }, a);
  const c = s.grant('c', { tools: ['read'] }, b); const d = s.grant('d', { tools: ['read'] }, a);
  assert.throws(() => s.revoke('b', '', c), code('NOT_ABOVE')); assert.throws(() => s.revoke('b', '', d), code('NOT_ABOVE'));
  s.revoke('b', 'done', a);
  assert.equal(s.authorise(c, 'read', {}).code, 'REVOKED'); assert.ok(s.authorise(d, 'read', {}).allowed);
  assert.throws(() => s.grant('e', { tools: ['read'] }, b), code('REVOKED'));
  assert.ok(s.audit().ok);
});

test('one agent cannot use another agent\'s chain', () => {
  const s = fresh();
  const a = s.grant('a', { tools: ['*'] }); const b = s.grant('b', { tools: ['read'] });
  assert.equal(s.authorise({ ...b, chain: a.chain }, 'write', {}).code, 'WRONG_KEY');
  assert.ok(!s.audit().ok, 'the attempt also shows up in the audit');
});

test('the audit notices edits, deletions, swaps and invented records', () => {
  const s = fresh(); const a = s.grant('a', { tools: ['read'] });
  s.authorise(a, 'read', { x: 1 }); s.authorise(a, 'write', {}); s.authorise(a, 'read', { x: 2 });
  assert.ok(s.audit().ok);
  const lines = readFileSync(s.ledgerPath, 'utf8').trim().split('\n');
  const attempt = (l) => { writeFileSync(s.ledgerPath, `${l.join('\n')}\n`); return s.audit().ok; };
  assert.equal(attempt(lines.map((l) => l.replace('"allowed":false', '"allowed":true'))), false);
  assert.equal(attempt([lines[0], lines[1], lines[3]]), false);
  assert.equal(attempt([lines[0], lines[2], lines[1], lines[3]]), false);
  assert.equal(attempt([...lines, lines[3]]), false);
  assert.equal(attempt([...lines, 'not json']), false);
  assert.equal(attempt(lines), true);
});

test('separate processes cannot overspend a budget or fork the ledger', async () => {
  const s = fresh(); s.grant('a', { tools: ['read'], maxCalls: 10 });
  const index = new URL('../src/index.js', import.meta.url).href;
  const script = `import {Store} from ${JSON.stringify(index)};const s=new Store(${JSON.stringify(s.dir)});const a=s.agent('a');let n=0;for(let i=0;i<8;i++)n+=s.authorise(a,'read',{i}).allowed;console.log(n)`;
  const runs = await Promise.all([1, 2, 3, 4].map(() => promisify(execFile)(process.execPath, ['--input-type=module', '-e', script])));
  assert.equal(runs.reduce((t, r) => t + Number(r.stdout), 0), 10);
  const audit = s.audit(); assert.ok(audit.ok, audit.problems.join()); assert.equal(audit.count, 33);
});

test('the report escapes text that came from agents', () => {
  const s = fresh(); const a = s.grant('a', { tools: ['read'] });
  s.authorise(a, '<img src=x onerror=alert(1)>', {});
  assert.ok(!renderReport(s).includes('<img'));
});
