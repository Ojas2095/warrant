const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const time = (iso) => `${iso.slice(11, 19)} UTC`;

export function renderReport(store) {
  const events = store.events();
  const audit = store.audit();
  const revoked = store.revoked(events);
  const grants = events.filter((e) => e.type === 'grant').map((e) => e.warrant.body);
  const calls = events.filter((e) => e.type === 'call');
  const nameOf = new Map(grants.map((g) => [g.id, g.subject]));
  const byKey = new Map(grants.map((g) => [g.subjectKey, g]));

  const node = (g, dead) => {
    const off = dead || revoked.has(g.id);
    const mine = calls.filter((c) => c.path.at(-1) === g.id);
    const no = mine.filter((c) => !c.allowed).length;
    const kids = grants.filter((k) => byKey.get(k.issuerKey)?.id === g.id);
    const s = g.scope;
    const facts = [s.tools.join(', '), s.overrule === 'any' ? 'may overrule others' : 'overrules only its own entries', s.maxCalls !== null && `${s.maxCalls} calls, shared downward`, ...Object.entries(s.limits).map(([k, v]) => `${k} up to ${v}`)].filter(Boolean);
    return `<li><button data-agent="${esc(g.subject)}" class="${off ? 'off' : ''}"><b>${esc(g.subject)}</b>${off ? '<em>revoked</em>' : ''}<span>${facts.map(esc).join('<br>')}</span><small>${mine.length - no} allowed, ${no} refused</small></button>${kids.length ? `<ul>${kids.map((k) => node(k, off)).join('')}</ul>` : ''}</li>`;
  };

  const row = (e) => {
    if (e.type === 'grant') {
      const by = byKey.get(e.warrant.body.issuerKey)?.subject ?? 'root';
      return ['grant', e.warrant.body.subject, `Warrant from ${by}`, '', ''];
    }
    if (e.type === 'revoke') return ['revoke', e.subject, 'Warrant revoked', e.reason, ''];
    return [e.allowed ? 'yes' : 'no', e.agent, e.tool, e.reason ?? '', ['root', ...e.path.map((id) => nameOf.get(id) ?? '?')].join(' / ')];
  };
  const word = { grant: 'Granted', revoke: 'Revoked', yes: 'Allowed', no: 'Refused' };

  return `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Warrant report</title><style>
:root{--ink:#17211b;--paper:#f4f5ef;--card:#fff;--line:#cfd4c8;--mute:#5b665e;--ok:#1d6b45;--no:#a92f1e;--stamp:#24408e;color-scheme:light}
*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);font:16px/1.5 system-ui,sans-serif}main{max-width:1120px;margin:auto;padding:32px 20px 64px}
h1{font-size:34px;line-height:1.15;margin:0 0 6px;letter-spacing:-.02em}h2{font-size:20px;margin:36px 0 12px}p{margin:0;max-width:62ch}.bar{display:flex;flex-wrap:wrap;gap:12px 28px;align-items:flex-end;justify-content:space-between;border-bottom:2px solid var(--ink);padding-bottom:18px}
.seal{border:2px solid;padding:8px 14px;font-weight:700;border-radius:4px;color:${audit.ok ? 'var(--ok)' : 'var(--no)'}}
.tree,.tree ul{list-style:none;margin:0;padding:0}.tree ul{margin-left:22px;padding-left:22px;border-left:2px solid var(--line)}.tree li{padding-top:10px}
.tree button{font:inherit;color:inherit;text-align:left;background:var(--card);border:1px solid var(--line);border-radius:6px;padding:10px 14px;cursor:pointer;display:inline-grid;gap:2px;min-width:260px;max-width:100%}
.tree button:hover,.tree button:focus-visible{border-color:var(--stamp);outline:2px solid var(--stamp);outline-offset:1px}.tree button[aria-pressed=true]{background:#e7ebf7;border-color:var(--stamp)}
.tree span,.tree small{color:var(--mute);font-size:14px}.tree em{font-style:normal;font-size:14px;color:var(--no);font-weight:700}.off b{text-decoration:line-through}
.wrap{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:6px}table{border-collapse:collapse;width:100%;font-size:15px}th,td{text-align:left;vertical-align:top;padding:9px 12px;border-bottom:1px solid var(--line)}tr:last-child td{border:0}th{font-size:14px;color:var(--mute)}
.no td:nth-child(2),.revoke td:nth-child(2){color:var(--no);font-weight:700}.yes td:nth-child(2){color:var(--ok);font-weight:700}.grant td:nth-child(2){color:var(--stamp);font-weight:700}td small{display:block;color:var(--mute);font-size:14px}code{font:14px ui-monospace,monospace;overflow-wrap:anywhere}
.filters{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}.filters button{font:inherit;font-size:15px;padding:6px 14px;border:1px solid var(--line);background:var(--card);border-radius:4px;cursor:pointer}.filters button[aria-pressed=true]{background:var(--ink);color:#fff;border-color:var(--ink)}
</style><main><div class="bar"><div><h1>Who let the agent do that?</h1><p>${grants.length} agents made ${calls.length} calls. ${calls.filter((c) => !c.allowed).length} were refused.</p></div><div class="seal">${audit.ok ? `Ledger intact: ${audit.count} records checked` : `Ledger altered: ${audit.problems.length} problems`}</div></div>
${audit.ok ? '' : `<h2>Problems</h2><ul>${audit.problems.map((p) => `<li>${esc(p)}</li>`).join('')}</ul>`}
<h2>Chain of authority</h2><p>No agent can do more than the one above it. Select one to see only its records.</p><ul class="tree">${grants.filter((g) => !g.parent).map((g) => node(g, false)).join('')}</ul>
<h2>Ledger</h2><div class="filters"><button data-f="all" aria-pressed="true">All</button><button data-f="no" aria-pressed="false">Refused only</button></div>
<div class="wrap"><table><thead><tr><th>#</th><th>Result</th><th>Agent</th><th>Action</th><th>Authority</th><th>Time</th></tr></thead><tbody>${events.map((e) => { const [k, who, what, why, path] = row(e); return `<tr class="${k}" data-agent="${esc(who)}"><td>${e.n}</td><td>${word[k]}</td><td>${esc(who)}</td><td><code>${esc(what)}</code>${why ? `<small>${esc(why)}</small>` : ''}</td><td>${esc(path)}</td><td style="white-space:nowrap">${time(e.at)}</td></tr>`; }).join('')}</tbody></table></div>
<p style="margin-top:16px;color:var(--mute);font-size:14px">Last record: <code>${audit.head ?? 'none'}</code></p></main><script>
let agent='',only='all';const rows=[...document.querySelectorAll('tbody tr')];
const draw=()=>rows.forEach(r=>r.hidden=(agent&&r.dataset.agent!==agent)||(only==='no'&&!r.classList.contains('no')));
document.querySelectorAll('.tree button').forEach(b=>b.onclick=()=>{agent=agent===b.dataset.agent?'':b.dataset.agent;document.querySelectorAll('.tree button').forEach(x=>x.setAttribute('aria-pressed',x.dataset.agent===agent));draw()});
document.querySelectorAll('.filters button').forEach(b=>b.onclick=()=>{only=b.dataset.f;document.querySelectorAll('.filters button').forEach(x=>x.setAttribute('aria-pressed',x===b));draw()});
</script></html>`;
}
