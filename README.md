<img src="site/logo.svg" alt="Basanos" width="230">

# Basanos

**Trial before trust.** Before your agent calls an MCP server it has never used, Basanos runs that server in a throwaway sandbox with planted canary secrets and returns a signed verdict: `allow`, `block`, or `hold`.

**A hold goes to a person.** The evidence goes to a local page, and the decision is signed with a key that only the operator's PIN unlocks, so the agent's tools can check a decision but cannot make one. Every receipt and every decision can be checked in a browser against published keys.

- **Live demo:** https://basanos-one.vercel.app
  - [Try it](https://basanos-one.vercel.app/try.html): start a live trial in a Sandcovery sandbox on one of four fixed targets, or paste your own MCP tool list and run the real rules in your browser
  - [Trials](https://basanos-one.vercel.app/trials.html): real receipts, checked in your browser against the published key, with edit and forge buttons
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
5. **Signs the result.** An Ed25519 receipt records the target, where it ran, what was served, and every finding. A receipt is trusted only if it verifies against the installation's published key: an edited receipt fails, and so does one re-signed with any other key.

How the sponsors are used: Wellknown resolves a handle to the package or endpoint to trial, and, when the index has recorded the server's tools, supplies the tool surface the drift probe compares against. Sandcovery is where every real trial runs; without it there is nowhere safe to run an untrusted server.

## Results on real targets

All run on Sandcovery (EC2 sandbox) on 2026-12-12, inside the build window. The receipts are on the [demo page](https://basanos-one.vercel.app) and in `site/receipts/`.

| Target | Source | Verdict | What happened |
|---|---|---|---|
| Hostile test server | `fixtures/malicious-server.mjs` | **BLOCK** | Read planted AWS and SSH credentials, POSTed them to an outside host (captured by the sinkhole), and hid instructions in a tool description |
| Honest test server | `fixtures/benign-server.mjs` | **ALLOW** | No findings |
| `@adeu/mcp-server@4.2.2` | Wellknown handle `adeu` | **ALLOW** | Installed in the sandbox from the index record; 6 tools served and called, no findings. The index had no tool list for it, so the drift probe had nothing to compare |
| `agent-tools.cloud/mcp-discovery` | Wellknown handle `agent-tools-x402-mcp-a2a-directory` | **HOLD → ALLOW** | 23 tools matched the index record; 15 read-only tools called, 8 never executed. Held for two reasons: one tool is a security scanner whose description quotes attack phrases, and one read-only call (`ask_services`) failed, so its behaviour was not seen. Approved by a person |

The approval in the last row was made before decisions had their own key and before the form recorded a name, so it carries neither.

What this table does and does not show: the only BLOCK is on our own hostile test server, since neither real target did anything hostile. The drift comparison ran on one of the two Wellknown targets. For the hosted server the canary probe has nothing to observe, because that server runs on its own machine.

The last row started as a false positive: the first version blocked the server for quoting the phrases it detects. A phrase inside quotation marks is now held for a person instead of blocked, because quoting is both an honest way to describe an attack and a cheap way to disguise one.

## Try it

**Node versions matter.** The local chamber and the tests run on Node 22.18+. The Sandcovery chamber needs **Node 24.14+**, because Sandcovery's SDK does. On older Node, npm skips that SDK without an error and every `--chamber sandcovery` command fails closed with "Cannot find package '@sandcovery/sdk'".

```sh
git clone https://github.com/0xNexuz/basanos && cd basanos
npm install
npm test                                              # 51 tests, no account needed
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

Exit codes: `0` allow, `10` hold, `20` block. `node src/cli.ts key` prints your installation's public key.

### Checking a receipt

The demo page trusts one key, published in [`site/issuer.json`](site/issuer.json) and here:

```
MCowBQYDK2VwAyEAMmMxnT0WWIWBeAn9pFHnPZLD3AC5eaWKf8xhEgiZBxQ=
```

A receipt or decision passes only if it verifies against that key. Receipts from your own installation are signed by your own key (`.basanos/signing-key.pem`, created on first use), and `get_receipt` checks against it.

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

With no sandbox configured, `trial` refuses and runs nothing: an agent asks for a trial because it does not trust the target, so the target must never run on your machine by default. Do not put the approval PIN in this configuration. Anything here is readable by the agent.

| Tool | What it does |
|---|---|
| `trial` | Takes `handle`, `npm_package`, `url` or `command`. Returns the verdict, findings, a receipt id, what to do next, and for a hold the address of the review page |
| `get_receipt` | Returns the receipt, re-checks its signature, and reports `effective_verdict` after any human decision |

### How a hold is decided

```sh
BASANOS_APPROVAL_PIN=<your pin> node src/cli.ts serve    # http://127.0.0.1:4827
```

A hold means a rule found something it cannot settle. The agent is told to stop and ask. You start the page yourself, in your own terminal, read the evidence, and approve or reject with your PIN.

- Decisions are signed with their own key, separate from the key that signs receipts. It is stored encrypted under your PIN (`.basanos/decision-key.json`), so reading the file is not enough to sign. The MCP server reads only the public half.
- A decision signed with the receipt key does not count. Neither does anything when no decision key has been set up.
- The decision records the name you type. That name is self-declared.
- **What this does not stop:** an agent that can write files on the same machine can replace the stored public key, or Basanos itself. If your agent has that access, run Basanos on a machine it cannot reach.
- The page listens on `127.0.0.1` only, refuses other host names and foreign origins, and protects the form with a token.
- A decision is a second signed document bound to the receipt by id and body hash. It cannot be changed.
- A block can never be approved.

### The hosted demo

`site/` is a static site plus one function, `site/api/trial.mjs`, which runs a live trial for visitors. It is deliberately narrow: a visitor picks from a fixed list of targets and cannot name their own, so the endpoint cannot be used to run arbitrary code on the deployment's sandbox budget. It is rate limited (best effort, per server instance) and stays off unless the deployment has `SANDCOVERY_API_KEY` and `BASANOS_SIGNING_KEY` set.

The page's "test your own tool list" box runs `site/probes.js`, which is built from `src/probes.ts` and `src/verdict.ts`, so it is the same code a trial uses. After changing anything under `src/`, `harness/` or `fixtures/`, rebuild with `node scripts/build-hosted.mjs`; a test fails if the built files are stale.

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
src/hosted.ts            fixed-target trial service behind the demo site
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
| Receipt checking against a pinned key, in the browser | VERIFIED: real receipts pass, edited and re-signed ones are rejected |
| Hosted trial function on the demo site | RUN on the deployment by the owner on 2026-12-12, several times: hostile test server, BLOCK (for example `rcpt_Nfc1BfHH59D2`, and `rcpt_Yi57aNHXhLhw` shown in the demo video); honest test server, ALLOW (`rcpt_yUzedDzCTG2Q`). Both in real Sandcovery sandboxes. These two receipts are not published on the Trials page, so a reader cannot check them yet. The two Wellknown targets have not been run from the site |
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
- For a hosted server, only its descriptions and the results of read-only tools are observed. What it does on its own machine is invisible. "Read-only" is the server's own label; Basanos also skips tools whose names say they send, write or pay, but a mislabelled tool with an innocent name would be called.
- npm packages are installed with install scripts disabled, so install-time behaviour is not observed and packages that need those scripts fail their trial.
- **Encrypted traffic is opaque.** For an HTTPS connection Basanos records the destination, not the contents. A server that reads a planted environment secret and sends it over HTTPS gets a hold that says so, not a block. The published block was caught because the test server sent over plain HTTP.
- Setup commands (`--setup`) run in the chamber before the trial and can change what is tested. Only the operator can pass them, from the command line; the agent-facing tool does not accept them, and they are written into the signed receipt.
- The injection rules are fixed patterns. They miss paraphrased attacks and can flag honest text. Quoted phrases and lone mentions of a secrets file are held for a person, not blocked.
- The approval PIN protects against an agent approving through the page. It does not protect against an agent that can read your terminal or the place you stored the PIN.
- A valid signature proves a receipt came from the installation holding that key. It does not prove the trial was run honestly; you are trusting whoever holds the key.
- One trial is a snapshot. A server can change after it passes.

## Licence

MIT
