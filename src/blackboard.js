import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { WarrantError } from './warrant.js';

// Blackboard MCP records whatever worker_id the caller types. The gate replaces it with the verified name.
export function stampIdentity(tool, args, agent) {
  return tool === 'bb_add_entries' ? { ...args, worker_id: agent } : args;
}

const entriesOf = (args) => {
  if (typeof args?.entries !== 'string') return Array.isArray(args?.entries) ? args.entries : [];
  try { const v = JSON.parse(args.entries); return Array.isArray(v) ? v : []; } catch { return []; }
};

// Superseding removes another agent's finding from the active state, so it needs its own permission.
export function overruleCheck(projectDir, tool, args, agent) {
  return (scope) => {
    if (tool !== 'bb_add_entries' || scope.overrule === 'any') return;
    const targets = entriesOf(args).flatMap((e) => (Array.isArray(e?.supersedes_entries) ? e.supersedes_entries : []));
    if (!targets.length) return;
    const id = String(args.blackboard_id ?? '');
    const path = join(projectDir, '.blackboard', id, 'state.json');
    if (!/^[\w-]+$/.test(id) || !existsSync(path)) throw new WarrantError('CANNOT_VERIFY', 'cannot tell who wrote the entries being overruled');
    const entries = JSON.parse(readFileSync(path, 'utf8')).entries ?? [];
    for (const target of targets) {
      const entry = entries.find((e) => e.id === target);
      if (!entry) throw new WarrantError('CANNOT_VERIFY', `${target} is not on this blackboard, so its author cannot be checked`);
      if (entry.created_by !== agent) throw new WarrantError('OVERRULES_OTHERS', `${target} was written by ${entry.created_by}; ${agent} may only overrule its own entries`);
    }
  };
}
