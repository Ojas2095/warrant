#!/usr/bin/env node
import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { Store, WarrantError, renderReport, runGate } from '../src/index.js';

const HELP = `warrant - signed, narrowing permissions for teams of AI agents

  warrant init                                   create the root key in .warrant/
  warrant grant <agent> --tools a,b [options]    give an agent a warrant
  warrant revoke <agent> [--from <agent>] [--reason text]
  warrant show <agent>                           what it may do, and who allowed it
  warrant audit                                  re-check the whole ledger
  warrant report [file.html]                     write a page you can open or share
  warrant gate --agent <agent> -- <command...>   run an MCP server behind the gate

Options for grant
  --from <agent>      delegate from this agent instead of the root
  --overrule any      may supersede entries that other agents wrote (default: own)
  --max-calls <n>     budget, shared with everyone it delegates to
  --limit name=n      largest value allowed for a numeric argument (repeatable)
  --hours <n>         how long it lasts
  --depth <n>         how many further levels it may delegate (default 0)

  --dir <path>        where state is kept (default .warrant, or WARRANT_DIR)`;

const split = process.argv.indexOf('--');
const own = process.argv.slice(2, split === -1 ? undefined : split);
const rest = split === -1 ? [] : process.argv.slice(split + 1);

async function main() {
  const { values: o, positionals: [cmd, name] } = parseArgs({
    args: own,
    allowPositionals: true,
    options: {
      tools: { type: 'string' }, from: { type: 'string' }, overrule: { type: 'string' }, reason: { type: 'string' },
      'max-calls': { type: 'string' }, limit: { type: 'string', multiple: true }, hours: { type: 'string' },
      depth: { type: 'string' }, dir: { type: 'string' }, agent: { type: 'string' }, help: { type: 'boolean', short: 'h' },
    },
  });
  const dir = resolve(o.dir ?? process.env.WARRANT_DIR ?? '.warrant');
  const store = new Store(dir);
  if (o.help || !cmd) return console.log(HELP);
  if (cmd === 'init') { Store.init(dir); return console.log(`Root key created in ${dir}. Keep root.key private.`); }
  if (cmd === 'grant') {
    const from = o.from ? store.agent(o.from) : null;
    const up = from?.chain.at(-1).body.scope;
    const limits = Object.fromEntries((o.limit ?? []).map((l) => { const i = l.lastIndexOf('='); return [l.slice(0, i), i > 0 && l.slice(i + 1) !== '' ? Number(l.slice(i + 1)) : NaN]; }));
    const bundle = store.grant(name, {
      tools: (o.tools ?? '').split(',').map((t) => t.trim()).filter(Boolean),
      overrule: o.overrule,
      maxCalls: o['max-calls'] !== undefined ? Number(o['max-calls']) : up?.maxCalls,
      limits: { ...up?.limits, ...limits },
      expiresAt: o.hours !== undefined ? new Date(Date.now() + Number(o.hours) * 3600e3).toISOString() : up?.expiresAt,
      depth: o.depth !== undefined ? Number(o.depth) : 0,
    }, from);
    return console.log(`Granted: ${['root', ...bundle.chain.map((w) => w.body.subject)].join(' -> ')}`);
  }
  if (cmd === 'revoke') { store.revoke(name, o.reason, o.from ? store.agent(o.from) : null); return console.log(`Revoked ${name} and everyone it delegated to.`); }
  if (cmd === 'show') {
    const { chain } = store.agent(name);
    return console.log(JSON.stringify({ chain: ['root', ...chain.map((w) => w.body.subject)], scope: chain.at(-1).body.scope }, null, 2));
  }
  if (cmd === 'audit') {
    const a = store.audit();
    console.log(a.ok ? `OK: ${a.count} records, every hash and signature checks out.\nHead: ${a.head}` : `PROBLEMS FOUND\n${a.problems.map((p) => `  ${p}`).join('\n')}`);
    process.exitCode = a.ok ? 0 : 1;
    return undefined;
  }
  if (cmd === 'report') { const file = resolve(name ?? 'warrant-report.html'); writeFileSync(file, renderReport(store)); return console.log(`Wrote ${file}`); }
  if (cmd === 'gate') {
    if (!o.agent || !rest.length) throw new WarrantError('USAGE', 'usage: warrant gate --agent <agent> -- <command...>');
    process.exitCode = (await runGate({ store, agent: o.agent, command: rest[0], args: rest.slice(1) })) ?? 1;
    return undefined;
  }
  throw new WarrantError('USAGE', `unknown command "${cmd}". Try: warrant --help`);
}

main().catch((err) => {
  console.error(err instanceof WarrantError ? `${err.code}: ${err.message}` : err.message);
  process.exitCode = 1;
});
