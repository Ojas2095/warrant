import { randomUUID } from 'node:crypto';
import { canonical, publicKeyOf, sha256, sign, verify } from './crypto.js';

export class WarrantError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'WarrantError';
    this.code = code;
  }
}

const fail = (code, message) => { throw new WarrantError(code, message); };

// A tool pattern is an exact name, a prefix ending in "*", or "*" alone.
export const matches = (pattern, tool) =>
  pattern.endsWith('*') ? tool.startsWith(pattern.slice(0, -1)) : pattern === tool;

const covers = (parent, child) =>
  parent.endsWith('*') ? child.startsWith(parent.slice(0, -1)) : parent === child;

const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

export function normaliseScope(input) {
  const scope = {
    tools: [...new Set(input.tools ?? [])].sort(),
    overrule: input.overrule ?? 'own',
    maxCalls: input.maxCalls ?? null,
    limits: { ...(input.limits ?? {}) },
    expiresAt: input.expiresAt ?? null,
    depth: input.depth ?? 0,
  };
  if (!scope.tools.length) fail('BAD_SCOPE', 'a warrant must name at least one tool');
  for (const t of scope.tools) {
    if (typeof t !== 'string' || !/^[\w.\-/:]*\*?$/.test(t) || !t) fail('BAD_SCOPE', `bad tool pattern: ${t}`);
  }
  if (!['own', 'any'].includes(scope.overrule)) fail('BAD_SCOPE', 'overrule must be "own" or "any"');
  if (scope.maxCalls !== null && (!Number.isInteger(scope.maxCalls) || scope.maxCalls < 0)) fail('BAD_SCOPE', 'maxCalls must be a whole number');
  if (!Number.isInteger(scope.depth) || scope.depth < 0) fail('BAD_SCOPE', 'depth must be a whole number');
  for (const [k, v] of Object.entries(scope.limits)) if (!Number.isFinite(v)) fail('BAD_SCOPE', `limit ${k} must be a number`);
  if (scope.expiresAt !== null) {
    if (Number.isNaN(Date.parse(scope.expiresAt))) fail('BAD_SCOPE', 'expiresAt must be a date');
    scope.expiresAt = new Date(scope.expiresAt).toISOString();
  }
  return scope;
}

// Every way a child could be broader than its parent. An empty list means it only narrows.
export function widenings(parent, child) {
  const out = [];
  for (const t of child.tools) if (!parent.tools.some((p) => covers(p, t))) out.push(`tool "${t}" is not held by the parent`);
  if (parent.overrule === 'own' && child.overrule === 'any') out.push('parent may not overrule other agents');
  if (parent.maxCalls !== null && (child.maxCalls === null || child.maxCalls > parent.maxCalls)) out.push(`maxCalls exceeds the parent's ${parent.maxCalls}`);
  if (parent.expiresAt !== null && (child.expiresAt === null || child.expiresAt > parent.expiresAt)) out.push(`expiry is later than the parent's ${parent.expiresAt}`);
  for (const [k, v] of Object.entries(parent.limits)) {
    if (!Object.hasOwn(child.limits, k) || child.limits[k] > v) out.push(`limit "${k}" exceeds the parent's ${v}`);
  }
  if (child.depth >= parent.depth) out.push(`parent may delegate ${parent.depth} more level(s)`);
  return out;
}

export function issue({ issuerKey, subject, subjectPublicKey, scope, parent = null, now = new Date() }) {
  if (!/^[\w.\-]{1,64}$/.test(subject ?? '')) fail('BAD_SUBJECT', 'agent names use letters, digits, ".", "_" and "-"');
  const normal = normaliseScope(scope);
  if (parent) {
    if (publicKeyOf(issuerKey) !== parent.body.subjectKey) fail('WRONG_KEY', 'only the holder of a warrant can delegate from it');
    const wider = widenings(parent.body.scope, normal);
    if (wider.length) fail('WIDENS', wider.join('; '));
  }
  const body = {
    v: 1,
    id: randomUUID(),
    subject,
    subjectKey: subjectPublicKey,
    issuerKey: publicKeyOf(issuerKey),
    parent: parent ? digest(parent) : null,
    scope: normal,
    issuedAt: now.toISOString(),
  };
  return { body, sig: sign(body, issuerKey) };
}

export const digest = (warrant) => sha256(canonical(warrant));

// chain[0] is signed by the root key; each later warrant is signed by the holder of the one before it.
export function verifyChain(chain, rootPublicKey, { now = new Date(), revoked = new Set() } = {}) {
  if (!Array.isArray(chain) || !chain.length) fail('BAD_CHAIN', 'no warrant presented');
  chain.forEach((w, i) => {
    if (!isObject(w?.body) || w.body.v !== 1) fail('BAD_CHAIN', `link ${i} is not a warrant`);
    const { body, sig } = w;
    const signer = i === 0 ? rootPublicKey : chain[i - 1].body.subjectKey;
    if (body.issuerKey !== signer || !verify(body, sig, signer)) fail('BAD_SIGNATURE', `link ${i} (${body.subject}) was not signed by its issuer`);
    if (body.parent !== (i === 0 ? null : digest(chain[i - 1]))) fail('BAD_CHAIN', `link ${i} (${body.subject}) points at a different parent`);
    if (canonical(normaliseScope(body.scope)) !== canonical(body.scope)) fail('BAD_SCOPE', `link ${i} has a malformed scope`);
    if (i > 0) {
      const wider = widenings(chain[i - 1].body.scope, body.scope);
      if (wider.length) fail('WIDENS', `link ${i} (${body.subject}): ${wider.join('; ')}`);
    }
    if (body.scope.expiresAt !== null && now >= new Date(body.scope.expiresAt)) fail('EXPIRED', `${body.subject}'s warrant expired at ${body.scope.expiresAt}`);
    if (revoked.has(body.id)) fail('REVOKED', `${body.subject}'s warrant was revoked`);
  });
  return chain.at(-1).body;
}

function numbersNamed(value, name, found = []) {
  if (Array.isArray(value)) value.forEach((v) => numbersNamed(v, name, found));
  else if (isObject(value)) {
    for (const [k, v] of Object.entries(value)) {
      if (k === name) found.push(v);
      numbersNamed(v, name, found);
    }
  }
  return found;
}

// Checks one call against one scope. Budgets need the ledger, so they are checked in store.js.
export function checkCall(scope, tool, args) {
  if (!scope.tools.some((p) => matches(p, tool))) fail('TOOL_NOT_GRANTED', `"${tool}" is not in this warrant`);
  for (const [name, max] of Object.entries(scope.limits)) {
    for (const v of numbersNamed(args, name)) {
      if (typeof v !== 'number' || !(v <= max)) fail('OVER_LIMIT', `${name}=${JSON.stringify(v)} is over the limit of ${max}`);
    }
  }
}
