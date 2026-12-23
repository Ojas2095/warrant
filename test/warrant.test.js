import assert from 'node:assert/strict';
import { test } from 'node:test';
import { newKeyPair } from '../src/crypto.js';
import { checkCall, issue, matches, verifyChain, widenings, normaliseScope } from '../src/warrant.js';

const root = newKeyPair(); const a = newKeyPair(); const b = newKeyPair();
const code = (c) => (err) => err.code === c;
const top = (scope) => issue({ issuerKey: root.privateKey, subject: 'a', subjectPublicKey: a.publicKey, scope });
const under = (parent, scope) => issue({ issuerKey: a.privateKey, subject: 'b', subjectPublicKey: b.publicKey, scope, parent });

test('a delegated chain verifies back to the root', () => {
  const p = top({ tools: ['bb_*'], depth: 1 });
  assert.equal(verifyChain([p, under(p, { tools: ['bb_search'] })], root.publicKey).subject, 'b');
});

test('a child cannot be broader in any dimension', () => {
  const parent = normaliseScope({ tools: ['bb_*'], maxCalls: 5, limits: { amount: 100 }, expiresAt: '2030-01-01', depth: 1 });
  const ok = { tools: ['bb_get'], maxCalls: 5, limits: { amount: 100 }, expiresAt: '2030-01-01' };
  assert.deepEqual(widenings(parent, normaliseScope(ok)), []);
  for (const change of [{ tools: ['*'] }, { tools: ['b*'] }, { tools: ['pay'] }, { overrule: 'any' }, { maxCalls: 6 }, { maxCalls: null }, { limits: { amount: 101 } }, { limits: {} }, { expiresAt: '2030-01-02' }, { expiresAt: null }, { depth: 1 }]) {
    assert.equal(widenings(parent, normaliseScope({ ...ok, ...change })).length, 1, JSON.stringify(change));
  }
});

test('issuing a broader child is refused, and so is a hand-signed one', () => {
  const p = top({ tools: ['read'], depth: 1 });
  assert.throws(() => under(p, { tools: ['write'] }), code('WIDENS'));
  // A dishonest holder can sign anything, so the verifier has to check too.
  const loose = top({ tools: ['*'], depth: 1 });
  const forged = under(loose, { tools: ['write'] });
  assert.throws(() => verifyChain([p, forged], root.publicKey), code('BAD_CHAIN'));
});

test('edited, reordered, foreign and rootless chains are refused', () => {
  const p = top({ tools: ['read'], depth: 1 }); const c = under(p, { tools: ['read'] });
  const edited = structuredClone(p); edited.body.scope.tools = ['*'];
  assert.throws(() => verifyChain([edited], root.publicKey), code('BAD_SIGNATURE'));
  assert.throws(() => verifyChain([c], root.publicKey), code('BAD_SIGNATURE'));
  assert.throws(() => verifyChain([p], b.publicKey), code('BAD_SIGNATURE'));
  assert.throws(() => verifyChain([], root.publicKey), code('BAD_CHAIN'));
});

test('only the holder can delegate', () => {
  const p = top({ tools: ['read'], depth: 1 });
  assert.throws(() => issue({ issuerKey: b.privateKey, subject: 'b', subjectPublicKey: b.publicKey, scope: { tools: ['read'] }, parent: p }), code('WRONG_KEY'));
});

test('expiry and revocation anywhere in the chain stop the call', () => {
  const p = top({ tools: ['read'], depth: 1, expiresAt: '2030-01-01' }); const c = under(p, { tools: ['read'], expiresAt: '2029-01-01' });
  assert.throws(() => verifyChain([p, c], root.publicKey, { now: new Date('2029-01-01') }), code('EXPIRED'));
  assert.throws(() => verifyChain([p, c], root.publicKey, { revoked: new Set([p.body.id]) }), code('REVOKED'));
});

test('tool patterns and limits', () => {
  assert.ok(matches('bb_*', 'bb_add')); assert.ok(!matches('bb_add', 'bb_add_entries'));
  const s = normaliseScope({ tools: ['pay'], limits: { amount: 100 } });
  checkCall(s, 'pay', { amount: 100 });
  for (const args of [{ amount: 101 }, { amount: '50' }, { order: { lines: [{ amount: 500 }] } }]) assert.throws(() => checkCall(s, 'pay', args), code('OVER_LIMIT'));
  assert.throws(() => checkCall(s, 'refund', {}), code('TOOL_NOT_GRANTED'));
});

test('malformed scopes are refused', () => {
  for (const s of [{ tools: [] }, { tools: ['a*b'] }, { tools: ['a'], depth: -1 }, { tools: ['a'], maxCalls: 1.5 }, { tools: ['a'], limits: { x: NaN } }, { tools: ['a'], expiresAt: 'soon' }, { tools: ['a'], overrule: 'all' }]) assert.throws(() => normaliseScope(s), code('BAD_SCOPE'));
});
