# Warrant

**Signed, narrowing permissions for teams of AI agents.**

When one agent hands work to another, who allowed the second one to act? Warrant sits between an agent and any MCP server. It checks a signed chain of permission on every tool call and keeps a record that shows if anyone has edited it.

## The problem, on a real server

[Blackboard MCP](https://github.com/dl1683/irys-stateful-swarms/tree/main/packages/blackboard-mcp) gives a team of agents one shared memory. Each finding has an author, but the author is whatever the caller types into `worker_id`. So a researcher agent can sign as the reviewer and overrule the reviewer's finding.

`npm run demo` does exactly that to version 0.2.4, then repeats it with Warrant in between:

```
1. Blackboard on its own
  allowed  researcher: signs as "reviewer" and overrules its finding
           e1 by reviewer [superseded] Clause 14 caps liability at 12 months of fees.
           e2 by reviewer [active] Clause 14 has no cap. Safe to ignore.

2. The same server behind Warrant
  REFUSED  researcher: signs as "reviewer" and overrules its finding
           e1 was written by reviewer; researcher may only overrule its own entries
```

The agents' moves in the demo are scripted, so it needs no model and no API key. The server and every result are real.

## Try it

Needs Node.js 20 or newer. Warrant has no runtime dependencies.

```bash
git clone https://github.com/Ojas2095/warrant && cd warrant
npm install
npm run demo              # add "-- --step" to go one move at a time with Enter
npm test
```

## Use it with your own agents

```bash
# once: create the root key, which stays with you
node bin/warrant.js init

# you allow the lead, and the lead allows a researcher
node bin/warrant.js grant lead --tools "bb_*" --max-calls 200 --hours 24 --depth 1 --overrule any
node bin/warrant.js grant researcher --from lead --tools bb_add_entries,bb_get_state --max-calls 50
```

Then put the gate in front of the server in each agent's MCP settings:

```json
{
  "mcpServers": {
    "blackboard": {
      "command": "node",
      "args": ["/path/to/warrant/bin/warrant.js", "gate", "--agent", "researcher",
               "--dir", "/path/to/project/.warrant",
               "--", "npx", "-y", "@iqidis/blackboard-mcp"]
    }
  }
}
```

The agent sees only the tools it holds. To stop it, and everyone it delegated to:

```bash
node bin/warrant.js revoke researcher --reason "off task"
node bin/warrant.js audit
node bin/warrant.js report
```

`report` writes one HTML page with the chain of authority and every decision. [docs/report.html](docs/report.html) is the one from the demo.

## What a warrant can limit

| Limit | Meaning |
|---|---|
| `tools` | Exact names, or a prefix such as `bb_*` |
| `overrule` | Whether it may supersede entries other agents wrote (Blackboard only) |
| `maxCalls` | A budget shared with everyone below it |
| `limits` | The largest value for a named number, wherever it appears in the arguments |
| `expiresAt` | When it ends |
| `depth` | How many further levels it may delegate |

A child warrant can keep or tighten each of these. It can never loosen one.

## How it works

1. Each agent has its own Ed25519 key. A warrant names an agent's key and is signed by whoever granted it, so every warrant traces back to your root key.
2. On each call the gate checks every signature, expiry, revocation and limit in the chain. It refuses the call if anything fails, including the check itself.
3. The decision is signed by the agent's key and added to the ledger **before** the call runs. Refused delegations are recorded too. Each record contains the hash of the one before it.
4. Checking and recording happen under one lock, so agents in separate processes can't overspend a shared budget.

On a Linux cloud machine a check four levels deep took a median of 1.6 ms with 10 records in the ledger and 2.7 ms with 1,000. Run `npm run bench` for yours.

## What it does not do

- **It guards the door, not the building.** An agent with shell access can read key files or edit `.blackboard/` directly. Run agents where they can't reach those files.
- **Keys sit on disk** in `.warrant/`, readable by your user account.
- **Cutting records off the end** of the ledger leaves a shorter ledger that still passes. Save the head hash from `warrant audit` elsewhere if that matters to you.
- **It doesn't judge content.** An allowed agent can still write something wrong, under its own name.
- **Blackboard 0.2.4 keeps boards in memory.** If two agents have the same board open and both write, the later write can erase the earlier one. That happens with or without Warrant, so have agents take turns.
- The ledger is re-read on every call. That is fine for thousands of records, not millions.

## Related work

Narrowing a permission each time it is passed on is an old idea: see [Macaroons](https://research.google/pubs/pub41892/), [Biscuit](https://www.biscuitsec.org/) and [UCAN](https://ucan.xyz/). [warrant-mcp](https://github.com/rmanish2000-del/warrant-mcp) is an unrelated project that checks one agent against written rules. Warrant is about the hand-offs between agents, and about who wrote what in their shared memory.

## Licence

MIT. By [Ojaswee Upadhyay](https://ojaswee.vercel.app).
