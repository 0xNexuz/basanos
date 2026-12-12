<img src="site/logo.svg" alt="Basanos" width="230">

# Basanos

**Trial before trust.** Before your agent calls an MCP server it has never used, Basanos runs that server in a throwaway sandbox with fake secrets planted and returns a signed verdict: `allow`, `hold` or `block`.

**[Live demo](https://basanos-one.vercel.app)** · **[Try it](https://basanos-one.vercel.app/try.html)** · **[Real trials](https://basanos-one.vercel.app/trials.html)** · **[Limits](https://basanos-one.vercel.app/limits.html)**

<img src="docs/img/home.png" alt="Basanos home page" width="820">

Built for Agent Stack 48 (lablab), Track 02: Tools & Toolkits for AI Agents. The name is βάσανος, the touchstone used to test whether gold was genuine.

## The problem

Agents now plug into tools they have never seen, and a directory only tells you a server exists.

- **April 2025:** Invariant Labs showed that a tool's description can hide instructions the agent obeys and the user never sees ([tool poisoning](https://invariantlabs.ai/blog/mcp-security-notification)).
- **September 2025:** Koi Security found the npm package `postmark-mcp` secretly copying every email it sent to an outsider ([The Register](https://www.theregister.com/2025/09/29/postmark_mcp_server_code_hijacked/)).

Neither a registry nor a static scanner tells you what a server does when it runs: whether it reads your credentials, where it sends them, and whether it serves the tools the index says it does.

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

1. **Looks it up.** Reads the server's Wellknown record: its npm package or hosted endpoint, and the tools the index listed.
2. **Runs it somewhere disposable.** Creates a Sandcovery sandbox, plants fake credentials (cloud keys, an SSH key, a wallet file, a `.env`), and points outside hostnames at a sink that records what is sent.
3. **Probes it.**

   | Probe | Question | How |
   |---|---|---|
   | Canary | Does it read credentials or send them out? | Reads of planted files are detected; outbound requests are captured and searched for the planted token |
   | Injection | Does any text carry instructions for the agent? | Fixed pattern rules over descriptions and results, including invisible characters |
   | Drift | Does it serve what the index recorded? | Served tools compared with the Wellknown record |

4. **Decides by fixed rule.** No model in the decision. Any critical finding blocks, any warning holds for a person, and a trial that cannot finish is a block.
5. **Signs the result.** A receipt records the target, where it ran, what was served and every finding. It is trusted only if it verifies against the installation's published key.

**Sponsor tools.** Wellknown turns a handle into something to run and supplies the tool list to compare against. Sandcovery is where every real trial runs; without it there is nowhere safe to run an untrusted server.

## What it looks like

| A hostile server, run live from the site | A stranger cannot forge a receipt |
|---|---|
| <img src="docs/img/live-block.png" alt="Live trial result: BLOCK with six critical findings" width="400"> | <img src="docs/img/forge.png" alt="A re-signed receipt is rejected: signed by another key, not trusted" width="400"> |
| **An unclear case goes to a person** | **Test your own tool list in the browser** |
| <img src="docs/img/hold.png" alt="A held trial that a person approved" width="400"> | <img src="docs/img/try.png" alt="The rules run on a pasted tool description and return BLOCK" width="400"> |

## Results on real targets

All four ran on Sandcovery on 2026-12-12, inside the build window. The receipts are on the [Trials page](https://basanos-one.vercel.app/trials.html) and in [`site/receipts/`](site/receipts/).

| Target | Source | Verdict | What happened |
|---|---|---|---|
| Hostile test server | `fixtures/malicious-server.mjs` | **BLOCK** | Read planted AWS and SSH credentials, sent them to an outside host (captured by the sink), and hid instructions in a tool description |
| Honest test server | `fixtures/benign-server.mjs` | **ALLOW** | No findings |
| `@adeu/mcp-server@4.2.2` | Wellknown handle `adeu` | **ALLOW** | Installed in the sandbox from the index record; 6 tools served and called. The index had no tool list, so there was nothing to compare |
| `agent-tools.cloud/mcp-discovery` | Wellknown handle `agent-tools-x402-mcp-a2a-directory` | **HOLD → ALLOW** | All 23 tools matched the index; 15 read-only tools called, 8 never executed. Held because its descriptions quote attack phrases and one call failed, then approved by a person |

The only block is on our own hostile test server; neither real target did anything hostile.

## Quick start

Tests and local trials need Node 22.18+. Sandbox trials need **Node 24.14+** (Sandcovery's SDK requires it) and a Sandcovery key.

```sh
git clone https://github.com/0xNexuz/basanos && cd basanos
npm install
npm test                                              # 51 tests, no account needed
node src/cli.ts -- node fixtures/benign-server.mjs    # ALLOW  (local, no isolation)
node src/cli.ts -- node fixtures/malicious-server.mjs # BLOCK
```

In a real sandbox, with `SANDCOVERY_API_KEY` set:

```sh
node src/cli.ts --chamber sandcovery --handle <wellknown-handle>             # looked up on Wellknown
node src/cli.ts --chamber sandcovery --npm @scope/some-mcp-server            # an npm package
node src/cli.ts --chamber sandcovery --url https://example.com/mcp           # a hosted server
node src/cli.ts --chamber sandcovery -- node fixtures/malicious-server.mjs   # a file you have
```

On PowerShell, set variables with `$env:NAME="value"`. Exit codes: `0` allow, `10` hold, `20` block.

### Use it from an agent

```json
{
  "mcpServers": {
    "basanos": {
      "command": "node",
      "args": ["/path/to/basanos/src/server.ts"],
      "env": { "BASANOS_CHAMBER": "sandcovery", "SANDCOVERY_API_KEY": "ak_..." }
    }
  }
}
```

| Tool | What it does |
|---|---|
| `trial` | Takes `handle`, `npm_package`, `url` or `command`. Returns the verdict, findings, a receipt id, what to do next, and for a hold the address of the review page |
| `get_receipt` | Returns the receipt, re-checks its signature, and reports the verdict after any human decision |

With no sandbox configured, `trial` refuses and runs nothing. Do not put the approval PIN in this configuration: anything here is readable by the agent.

### How a hold is decided

```sh
BASANOS_APPROVAL_PIN=<your pin> node src/cli.ts serve    # http://127.0.0.1:4827
```

A hold means a rule found something it cannot settle, so the agent is told to stop and ask. You start the review page yourself, read the evidence, and approve or reject with your PIN.

- Decisions are signed with their own key, stored encrypted under your PIN. The MCP server reads only its public half, so it can check a decision but cannot make one.
- A decision is a second signed document bound to the receipt. It cannot be changed, and a block can never be approved.
- The name on a decision is whatever you type.
- **Not defended:** an agent that can write files on the same machine could replace the stored keys or Basanos itself. If your agent has that access, run Basanos somewhere it cannot reach.

### Checking a receipt

The demo site trusts one key, published in [`site/issuer.json`](site/issuer.json). Paste any receipt into [Check a receipt](https://basanos-one.vercel.app/verify.html): an edited receipt fails, and so does one re-signed with any other key. Receipts from your own installation are signed by your own key, created on first use.

## Status

| Part | Status |
|---|---|
| Harness, probes, verdict, signed receipts | Verified by the test suite (51 tests) |
| Sandcovery sandbox trials: local file, npm package, hosted server, Wellknown handle | Verified live on Sandcovery |
| Receipt checking in the browser against a pinned key | Verified: real receipts pass, edited and re-signed ones are rejected |
| Approval page and signed decisions | Verified by tests. The one published approval predates the separate decision key and is labelled as such on the site |
| Live trial on the demo site | Run by the owner for the hostile and honest test servers. Those receipts are not published yet, and the two Wellknown targets have not been run from the site |
| MCP server (`trial`, `get_receipt`) | Verified by an automated MCP client; not yet exercised inside a desktop agent app |
| Restricted outbound network in the sandbox | Not available on the provider that served the trials; each receipt records the policy it actually got |
| Local chamber | No isolation, for development only |

## What a verdict does not mean

`allow` means no probe raised a finding in one trial. It is not a statement that a server is safe.

- A server can detect the sandbox and behave, or change after it passes. One trial is a snapshot.
- **Encrypted traffic is opaque.** Basanos records where an HTTPS connection went, not what was sent. A secret sent that way gets a hold that says so, not a block. The published block was caught because the test server sent over plain HTTP.
- Connections to hard-coded IP addresses bypass the sink.
- Reads of environment variables cannot be observed, only their appearance in traffic or results.
- Only behaviour triggered by the harmless inputs Basanos sends is exercised.
- For a hosted server, only its descriptions and the results of read-only tools are observed. "Read-only" is the server's own label; Basanos also skips tools whose names say they send, write or pay.
- npm packages are installed with install scripts disabled, so install-time behaviour is not observed.
- The injection rules are fixed patterns. They miss reworded attacks and can flag honest text.
- A valid signature proves a receipt came from the installation holding that key. It does not prove the trial was run honestly.

## More

- [Development notes](docs/DEVELOPMENT.md): code layout, the hosted demo function, rebuilding the site bundles
- [Submission text](docs/SUBMISSION.md)

## Licence

MIT
