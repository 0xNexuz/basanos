# Basanos

**Trial before trust.** Before your agent calls an MCP server it has never used, Basanos runs that server in a throwaway chamber with planted canary secrets, watches what it does, and returns a signed verdict: `allow`, `hold` or `block`.

Built for Agent Stack 48 (lablab), Track 02: Tools & Toolkits for AI Agents.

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
npm test                                              # 18 tests
node src/cli.ts -- node fixtures/benign-server.mjs    # ALLOW
node src/cli.ts -- node fixtures/malicious-server.mjs # BLOCK
```

Use it from an agent:

```json
{ "mcpServers": { "basanos": { "command": "node", "args": ["/path/to/basanos/src/server.ts"] } } }
```

## Status

| Part | Status |
|---|---|
| Harness, canary, injection and drift probes, verdict, signed receipts | VERIFIED locally by the test suite |
| MCP server (`trial`, `get_receipt`) over stdio | VERIFIED locally |
| Local chamber | REAL — LOCAL, **no isolation**, for development only |
| Sandcovery chamber (`--chamber sandcovery`) | UNVERIFIED: written against the SDK types, not yet run against the live API |
| Wellknown lookup (`--handle`) | UNVERIFIED: endpoint path known, response shape not yet confirmed live |
| DNS sinkhole sink mode | PARTIAL: resolver unit-tested; end-to-end run needs a sandbox with root |
| Human approval page for `hold` | NOT IMPLEMENTED |

## What a verdict does not mean

`allow` means no probe raised a finding in one trial. It is not a statement that a server is safe. Known gaps:

- A server can detect the chamber and behave.
- Connections to hard-coded IP addresses bypass the DNS sinkhole. In the Sandcovery chamber the sandbox's egress allowlist blocks them, but they are not recorded.
- In the local chamber, only traffic that honours proxy settings is seen.
- Encrypted payloads are not read; only the destination is recorded.
- Reads of environment variables cannot be observed, only their appearance in traffic or results.
- Only behaviour triggered by the benign inputs Basanos sends is exercised.
- Remote (HTTP) MCP servers are not supported yet; only servers started over stdio.

## Licence

MIT
