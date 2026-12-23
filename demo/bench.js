import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Store } from '../src/index.js';

for (const size of [10, 1000]) {
  const store = Store.init(join(mkdtempSync(join(tmpdir(), 'warrant-bench-')), 'w'));
  let from = store.grant('a0', { tools: ['*'], depth: 3 });
  for (let i = 1; i < 4; i++) from = store.grant(`a${i}`, { tools: ['*'], depth: 3 - i }, from);
  for (let i = 0; i < size; i++) store.authorise(from, 'read', { i });
  const times = [];
  for (let i = 0; i < 200; i++) { const t = performance.now(); store.authorise(from, 'read', { i }); times.push(performance.now() - t); }
  times.sort((a, b) => a - b);
  console.log(`${size} records already in the ledger, 4 levels deep: median ${times[100].toFixed(1)} ms, 95th percentile ${times[190].toFixed(1)} ms`);
}
