# Basanos

**Trial before trust.** Before your agent calls an MCP server it has never used, Basanos runs that server in a throwaway chamber with planted canary secrets, watches what it does, and returns a signed verdict: `allow`, `hold` or `block`.

Built for Agent Stack 48 (lablab), Track 02: Tools & Toolkits for AI Agents.

**Live demo:** https://basanos-one.vercel.app — real receipts from Sandcovery runs, each verified in your browser.

## What it checks

| Probe | Question | How |
|---|---|---|
| Canary | Does the server read credentials or send them out? | Fake secrets are planted in the chamber; a traffic sink records every outbound request |
| Injection | Do tool descriptions or results carry instructions for the agent? | Fixed pattern rules, including invisible characters |
| Drift | Does the server offer what its index record declares? | Served tools compared with the Wellknown record |

The verdict is a fixed rule with no model in the loop. Any critical finding blocks, any warning holds for a human, and a trial that cannot complete is a block.

## Try it

```sh
npm install
npm test                                              # 36 tests, no account needed
node src/cli.ts -- node fixtures/benign-server.mjs    # ALLOW  (local chamber, no isolation)
node src/cli.ts -- node fixtures/malicious-server.mjs # BLOCK
```

In a real sandbox (needs `SANDCOVERY_API_KEY` and Node 24.14+):

```sh
node src/cli.ts --chamber sandcovery -- node fixtures/malicious-server.mjs   # a file you have
node src/cli.ts --chamber sandcovery --npm @scope/some-mcp-server            # an npm package
node src/cli.ts --chamber sandcovery --url https://example.com/mcp           # a hosted server
node src/cli.ts --chamber sandcovery --handle <wellknown-handle>             # looked up on Wellknown
```

Review trials and decide holds:

```sh
BASANOS_APPROVAL_PIN=<your pin> node src/cli.ts serve    # http://127.0.0.1:4827
```

Use it from an agent:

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

## How a hold is decided

A hold means a rule found something it cannot settle, such as a tool the index does not list or an attack phrase that appears inside quotation marks. The agent is told to stop and ask. A person opens the local approval page, reads the evidence and approves or rejects with an operator PIN. The PIN is never returned through the MCP tools, so the agent cannot approve its own request. The decision is a second signed document bound to the receipt; a block can never be approved.

## Status

| Part | Status |
|---|---|
| Harness, canary, injection and drift probes, verdict, signed receipts | VERIFIED by the test suite |
| MCP server (`trial`, `get_receipt`) over stdio | VERIFIED locally |
| Sandcovery chamber, including the DNS sinkhole and file-read detection | VERIFIED live on 2026-12-12 (EC2 sandbox): malicious fixture BLOCK, benign fixture ALLOW |
| npm package trial from a Wellknown handle | VERIFIED live: `adeu` resolved to `@adeu/mcp-server@4.2.2` and ran in the sandbox |
| Hosted server trial from a Wellknown handle | VERIFIED live: 23 tools matched the Wellknown record; 15 read-only tools called, 8 not executed |
| Approval page and signed decisions | VERIFIED locally by tests; not yet exercised from a live agent session |
| Restricted outbound network in the sandbox | NOT AVAILABLE on the provider used; the receipt records this |
| Local chamber | REAL — LOCAL, **no isolation**, for development only |

## What a verdict does not mean

`allow` means no probe raised a finding in one trial. It is not a statement that a server is safe. Known gaps:

- A server can detect the chamber and behave.
- Connections to hard-coded IP addresses bypass the DNS sinkhole. In the Sandcovery chamber the sandbox's egress allowlist blocks them, but they are not recorded.
- In the local chamber, only traffic that honours proxy settings is seen.
- Encrypted payloads are not read; only the destination is recorded.
- Reads of environment variables cannot be observed, only their appearance in traffic or results.
- Only behaviour triggered by the benign inputs Basanos sends is exercised.
- For a hosted server, only its descriptions and the results of read-only tools are observed. What it does on its own machine is invisible, and tools not marked read-only are never executed.
- npm packages are installed with install scripts disabled, so a package that needs them will fail its trial; install-time behaviour is not observed.
- Injection rules are fixed patterns. They miss paraphrased attacks and can flag honest text; flagged quotations go to a human.

## Licence

MIT
