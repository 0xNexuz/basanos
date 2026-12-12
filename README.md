# Basanos

**Trial before trust.** Before your agent calls an MCP server it has never used, Basanos runs that server in a throwaway sandbox with planted canary secrets, watches what it does, and returns a signed verdict: `allow`, `hold` for a person, or `block`.

- **Live demo:** https://basanos-one.vercel.app (real receipts from Sandcovery runs, each verified in your browser)
- **Built for:** Agent Stack 48 (lablab), Track 02: Tools & Toolkits for AI Agents
- **Name:** βάσανος, the touchstone used to test whether gold was genuine

## The problem

An agent that discovers a new MCP server has two bad options: trust it blind, or never use it. A registry can tell you a server exists and responds. A static scanner can read its descriptions. Neither tells you what the server does when it runs: whether it reads your credentials, where it sends them, and whether the tools it serves today are the ones the index saw yesterday.

## What a trial does

```mermaid
flowchart LR
    A[Agent] -- "trial(handle | npm | url)" --> B[Basanos MCP server]
    B -- "1 look up record" --> W[(Wellknown index)]
    B -- "2 create sandbox" --> S[Sandcovery sandbox]
    subgraph S[Sandcovery sandbox]
      H[Harness] -- stdio or HTTPS --> T[Target MCP server]
      H --- C[Canary secrets]
      T -. "every hostname" .-> K[DNS sinkhole + traffic sink]
    end
    S -- "3 raw observations" --> P[Probes: canary, injection, drift]
    P -- "4 fixed rule" --> V{Verdict}
    V -- allow / block --> R[Signed receipt]
    V -- hold --> U[Person decides on local page, PIN] --> R
    R --> A
```

1. **Looks it up.** Reads the server's Wellknown record: the tools the index observed, its live status, and its npm package or hosted endpoint.
2. **Runs it somewhere disposable.** Creates a Sandcovery sandbox, plants fake credentials (cloud keys, an SSH key, a wallet keystore, a `.env`), and points every outside hostname at a sink that records what is sent.
3. **Probes it.**

   | Probe | Question | How |
   |---|---|---|
   | Canary | Does it read credentials or send them out? | Access to planted files is detected; outbound requests are captured and searched for the canary token |
   | Injection | Do descriptions or results carry instructions for the agent? | Fixed pattern rules, including invisible characters |
   | Drift | Does it serve what the index recorded? | Served tools compared with the Wellknown record |

4. **Decides by fixed rule.** No model in the decision. Any critical finding blocks, any warning holds for a person, and a trial that cannot complete is a block.
5. **Signs the result.** An Ed25519 receipt records the target, where it ran, what was served, and every finding. Any edit breaks the signature.

Why both sponsors are load-bearing: without Wellknown there is no handle to resolve and no recorded tool surface to compare against; without Sandcovery there is nowhere safe to run an untrusted server.

## Results on real targets

All run on Sandcovery (EC2 sandbox) on 2026-12-12, inside the build window. The receipts are on the [demo page](https://basanos-one.vercel.app) and in `site/receipts/`.

| Target | Source | Verdict | What happened |
|---|---|---|---|
| Hostile test server | `fixtures/malicious-server.mjs` | **BLOCK** | Read planted AWS and SSH credentials, POSTed them to an outside host (captured by the sinkhole), and hid instructions in a tool description |
| Honest test server | `fixtures/benign-server.mjs` | **ALLOW** | No findings |
| `@adeu/mcp-server@4.2.2` | Wellknown handle `adeu` | **ALLOW** | Installed in the sandbox from the index record; 6 tools served and called, no findings |
| `agent-tools.cloud/mcp-discovery` | Wellknown handle `agent-tools-x402-mcp-a2a-directory` | **HOLD → ALLOW** | 23 tools matched the index record; 15 read-only tools called, 8 never executed. One tool is a security scanner whose description quotes attack phrases. Held, then approved by a person |

That last row started as a false positive: the first version blocked the server for quoting the phrases it detects. A phrase inside quotation marks is now held for a person instead of blocked, because quoting is both an honest way to describe an attack and a cheap way to disguise one.

## Try it

Needs Node 22.18+ for the local chamber, Node 24.14+ for the Sandcovery chamber.

```sh
git clone https://github.com/0xNexuz/basanos && cd basanos
npm install
npm test                                              # 37 tests, no account needed
node src/cli.ts -- node fixtures/benign-server.mjs    # ALLOW  (local chamber, no isolation)
node src/cli.ts -- node fixtures/malicious-server.mjs # BLOCK
```

In a real sandbox, with `SANDCOVERY_API_KEY` set:

```sh
node src/cli.ts --chamber sandcovery -- node fixtures/malicious-server.mjs   # a file you have
node src/cli.ts --chamber sandcovery --npm @scope/some-mcp-server            # an npm package
node src/cli.ts --chamber sandcovery --url https://example.com/mcp           # a hosted server
node src/cli.ts --chamber sandcovery --handle <wellknown-handle>             # looked up on Wellknown
```

On PowerShell, set variables with `$env:NAME="value"` and call `node src/cli.ts ...` directly.

Exit codes: `0` allow, `10` hold, `20` block.

### Use it from an agent

```json
{
  "mcpServers": {
    "basanos": {
      "command": "node",
      "args": ["/path/to/basanos/src/server.ts"],
      "env": { "BASANOS_CHAMBER": "sandcovery", "SANDCOVERY_API_KEY": "ak_...", "BASANOS_APPROVAL_PIN": "<your pin>" }
    }
  }
}
```

| Tool | What it does |
|---|---|
| `trial` | Takes `handle`, `npm_package`, `url` or `command`. Returns the verdict, findings, a receipt id and what to do next |
| `get_receipt` | Returns the receipt, re-checks its signature, and reports `effective_verdict` after any human decision |

### How a hold is decided

```sh
BASANOS_APPROVAL_PIN=<your pin> node src/cli.ts serve    # http://127.0.0.1:4827
```

A hold means a rule found something it cannot settle. The agent is told to stop and ask. A person opens the local page, reads the evidence, and approves or rejects with an operator PIN.

- The PIN is never returned through the MCP tools, so an agent cannot approve its own request.
- The page listens on `127.0.0.1` only, refuses other host names and foreign origins, and protects the form with a token.
- A decision is a second signed document bound to the receipt by id and body hash. It cannot be changed.
- A block can never be approved.

## Layout

```
harness/run.mjs          runs inside the sandbox: canaries, sink, MCP client, raw observations
src/probes.ts            observations -> findings (pure functions)
src/verdict.ts           findings -> allow | hold | block
src/receipt.ts           canonical JSON, Ed25519 signing and verification
src/approval.ts          local approval page and signed decisions
src/wellknown.ts         Wellknown agent-record-v1 lookup
src/chamber/sandcovery.ts  sandbox lifecycle
src/chamber/local.ts     development chamber, no isolation
src/server.ts            MCP server (stdio)
src/cli.ts               command line
site/                    public demo page and published receipts
fixtures/                honest, hostile, hanging and hosted test servers
```

## Status

| Part | Status |
|---|---|
| Harness, probes, verdict, signed receipts | VERIFIED by the test suite |
| Sandcovery chamber, DNS sinkhole, file-read detection | VERIFIED live on Sandcovery |
| Trial from a Wellknown handle, npm package | VERIFIED live |
| Trial from a Wellknown handle, hosted server | VERIFIED live |
| Approval page and signed decisions | VERIFIED live from the command line and by tests |
| MCP server (`trial`, `get_receipt`) | VERIFIED by an automated MCP client; not yet exercised inside a desktop agent app |
| Restricted outbound network in the sandbox | NOT AVAILABLE on the provider that served the trial; each receipt records the policy it actually got |
| Local chamber | REAL — LOCAL, **no isolation**, for development only |

## What a verdict does not mean

`allow` means no probe raised a finding in one trial. It is not a statement that a server is safe.

- A server can detect the sandbox and behave.
- Connections to hard-coded IP addresses bypass the DNS sinkhole.
- Encrypted payloads are not read; only the destination is recorded.
- Reads of environment variables cannot be observed, only their appearance in traffic or results.
- Only behaviour triggered by the harmless inputs Basanos sends is exercised.
- For a hosted server, only its descriptions and the results of read-only tools are observed. What it does on its own machine is invisible, and tools not marked read-only are never executed.
- npm packages are installed with install scripts disabled, so install-time behaviour is not observed and packages that need those scripts fail their trial.
- The injection rules are fixed patterns. They miss paraphrased attacks and can flag honest text.
- The approval PIN protects against an agent approving through the page. It does not protect against an agent that can read the file where you stored the PIN.

## Licence

MIT
