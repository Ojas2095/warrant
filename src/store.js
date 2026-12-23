import { appendFileSync, existsSync, mkdirSync, readFileSync, rmdirSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { canonical, newKeyPair, publicKeyOf, sha256, sign, verify } from './crypto.js';
import { WarrantError, checkCall, issue, verifyChain } from './warrant.js';

const GENESIS = '0'.repeat(64);
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

export class Store {
  constructor(dir) {
    this.dir = dir;
    this.ledgerPath = join(dir, 'ledger.jsonl');
    this.lockPath = join(dir, '.lock');
  }

  static init(dir) {
    if (existsSync(join(dir, 'root.pub'))) throw new WarrantError('EXISTS', `${dir} is already set up`);
    mkdirSync(join(dir, 'agents'), { recursive: true });
    const root = newKeyPair();
    writeFileSync(join(dir, 'root.key'), root.privateKey, { mode: 0o600 });
    writeFileSync(join(dir, 'root.pub'), root.publicKey);
    writeFileSync(join(dir, '.gitignore'), '*\n');
    return new Store(dir);
  }

  get rootPublicKey() { return readFileSync(join(this.dir, 'root.pub'), 'utf8').trim(); }
  get rootKey() { return readFileSync(join(this.dir, 'root.key'), 'utf8').trim(); }
  agentPath(name) { return join(this.dir, 'agents', `${name}.json`); }

  // Several agents write here from separate processes, so check-then-append must be one step.
  // mkdir is atomic on every platform. A lock left by a crashed process is cleared after 10 seconds.
  locked(fn) {
    const deadline = Date.now() + 15000;
    for (;;) {
      try { mkdirSync(this.lockPath); break; } catch (err) {
        if (err.code !== 'EEXIST' && err.code !== 'EPERM') throw err;
        try { if (Date.now() - statSync(this.lockPath).mtimeMs > 10000) rmdirSync(this.lockPath); } catch { /* released meanwhile */ }
        if (Date.now() > deadline) throw new WarrantError('LOCKED', 'could not lock the ledger');
        sleep(5);
      }
    }
    try { return fn(); } finally { rmdirSync(this.lockPath); }
  }

  events() {
    if (!existsSync(this.ledgerPath)) return [];
    return readFileSync(this.ledgerPath, 'utf8').split('\n').filter(Boolean).map((line) => JSON.parse(line));
  }

  #append(events, event, key) {
    const body = { n: events.length, prev: events.at(-1)?.hash ?? GENESIS, at: new Date().toISOString(), ...event, by: publicKeyOf(key) };
    const sig = sign(body, key);
    const record = { ...body, sig, hash: sha256(canonical({ ...body, sig })) };
    appendFileSync(this.ledgerPath, `${JSON.stringify(record)}\n`);
    events.push(record);
    return record;
  }

  // Returns the agent's bundle: its private key plus the whole chain back to the root.
  grant(subject, scope, from = null) {
    return this.locked(() => {
      if (existsSync(this.agentPath(subject))) throw new WarrantError('EXISTS', `agent "${subject}" already has a warrant`);
      const events = this.events();
      if (from) verifyChain(from.chain, this.rootPublicKey, { revoked: this.revoked(events) });
      const keys = newKeyPair();
      const signer = from ? from.privateKey : this.rootKey;
      const warrant = issue({ issuerKey: signer, subject, subjectPublicKey: keys.publicKey, scope, parent: from?.chain.at(-1) ?? null });
      const bundle = { subject, privateKey: keys.privateKey, chain: [...(from?.chain ?? []), warrant] };
      writeFileSync(this.agentPath(subject), JSON.stringify(bundle, null, 2), { mode: 0o600, flag: 'wx' });
      this.#append(events, { type: 'grant', warrant }, signer);
      return bundle;
    });
  }

  agent(name) {
    if (!/^[\w.\-]{1,64}$/.test(name ?? '') || !existsSync(this.agentPath(name))) throw new WarrantError('UNKNOWN_AGENT', `no agent called "${name}"`);
    return JSON.parse(readFileSync(this.agentPath(name), 'utf8'));
  }

  // Only the root or someone above the target in its chain can revoke it. Everything below it stops too.
  revoke(subject, reason, by = null) {
    return this.locked(() => {
      const target = this.agent(subject).chain;
      const key = by ? by.privateKey : this.rootKey;
      const allowed = new Set([this.rootPublicKey, ...target.slice(0, -1).map((w) => w.body.subjectKey)]);
      if (!allowed.has(publicKeyOf(key))) throw new WarrantError('NOT_ABOVE', `only someone above "${subject}" can revoke it`);
      const events = this.events();
      if (by) verifyChain(by.chain, this.rootPublicKey, { revoked: this.revoked(events) });
      return this.#append(events, { type: 'revoke', id: target.at(-1).body.id, subject, reason: reason ?? '' }, key);
    });
  }

  revoked(events = this.events()) {
    return new Set(events.filter((e) => e.type === 'revoke').map((e) => e.id));
  }

  // The one place a decision is made. Allowed and refused calls are both recorded before anything runs.
  authorise(bundle, tool, args, extraCheck = () => {}) {
    return this.locked(() => {
      const events = this.events();
      let error = null;
      try {
        const own = verifyChain(bundle.chain, this.rootPublicKey, { revoked: this.revoked(events) });
        if (publicKeyOf(bundle.privateKey) !== own.subjectKey) throw new WarrantError('WRONG_KEY', 'this key does not hold this warrant');
        checkCall(own.scope, tool, args);
        extraCheck(own.scope);
        for (const { body } of bundle.chain) {
          if (body.scope.maxCalls === null) continue;
          const used = events.filter((e) => e.type === 'call' && e.allowed && e.path.includes(body.id)).length;
          if (used >= body.scope.maxCalls) throw new WarrantError('BUDGET_SPENT', `${body.subject}'s budget of ${body.scope.maxCalls} calls is spent`);
        }
      } catch (err) {
        if (!(err instanceof WarrantError)) throw err;
        error = err;
      }
      const record = this.#append(events, {
        type: 'call',
        agent: bundle.subject,
        path: bundle.chain.map((w) => w.body.id),
        tool,
        argsHash: sha256(canonical(args ?? {})),
        allowed: !error,
        ...(error && { code: error.code, reason: error.message }),
      }, bundle.privateKey);
      return { allowed: !error, code: error?.code, reason: error?.message, record };
    });
  }

  // A refused delegation never reaches authorise(), so it is recorded here.
  recordRefusal(bundle, tool, args, error) {
    return this.locked(() => this.#append(this.events(), {
      type: 'call', agent: bundle.subject, path: bundle.chain.map((w) => w.body.id), tool,
      argsHash: sha256(canonical(args ?? {})), allowed: false, code: error.code, reason: error.message,
    }, bundle.privateKey));
  }

  // Re-checks every hash, link, signature and grant from scratch.
  audit() {
    const problems = [];
    const holders = new Map();
    const parents = new Map();
    let prev = GENESIS;
    let events;
    try { events = this.events(); } catch { return { ok: false, count: 0, head: null, problems: ['ledger is not readable JSON'] }; }
    events.forEach((e, i) => {
      const { hash, sig, ...body } = e;
      const bad = (msg) => problems.push(`#${i}: ${msg}`);
      if (e.n !== i) bad(`expected number ${i}, found ${e.n}`);
      if (e.prev !== prev) bad('does not follow the record before it');
      if (sha256(canonical({ ...body, sig })) !== hash) bad('contents were changed after it was written');
      if (!verify(body, sig, e.by)) bad('signature is not valid');
      if (e.type === 'grant') {
        const w = e.warrant;
        const chain = [w];
        while (chain[0].body.parent) {
          const up = parents.get(chain[0].body.parent);
          if (!up) break;
          chain.unshift(up);
        }
        try { verifyChain(chain, this.rootPublicKey, { now: new Date(w.body.issuedAt) }); } catch (err) { bad(err.message); }
        if (e.by !== w.body.issuerKey) bad('grant was recorded by someone other than its issuer');
        parents.set(sha256(canonical(w)), w);
        holders.set(w.body.id, w);
      } else if (e.type === 'call') {
        const w = holders.get(e.path?.at(-1));
        if (!w) bad('call uses a warrant that was never granted');
        else if (w.body.subjectKey !== e.by || w.body.subject !== e.agent) bad(`call claims to be ${e.agent} but was signed by another key`);
      } else if (e.type === 'revoke') {
        let w = holders.get(e.id);
        const above = new Set([this.rootPublicKey]);
        while (w) { above.add(w.body.issuerKey); w = w.body.parent ? parents.get(w.body.parent) : null; }
        if (!holders.has(e.id) || !above.has(e.by)) bad('revocation was not made by someone above the target');
      } else bad(`unknown record type ${e.type}`);
      prev = hash;
    });
    return { ok: !problems.length, count: events.length, head: events.at(-1)?.hash ?? null, problems };
  }
}
