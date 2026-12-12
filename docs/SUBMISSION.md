# Submission text (Agent Stack 48)

## Title (43 characters)
Basanos: trial before trust for MCP servers

## Short description (242 characters)
Basanos runs an unknown MCP server in a Sandcovery sandbox with fake secrets planted before your agent uses it, and returns a signed verdict: allow, hold or block. Unclear cases go to a person, and anyone can check a receipt in their browser.

## Track
Track 02: Tools & Toolkits for AI Agents

Also entering: Best Use of Wellknown Technology, Best Use of Sandcovery Technology, Human+Tech Week (Human+AI Collaboration & Trust).

## Long description (1941 characters)
Discovery is not trust. In April 2025 Invariant Labs showed that a tool description can hide instructions the agent obeys and the user never sees. In September 2025 Koi Security found the npm package postmark-mcp secretly copying every email it sent to an outsider. A directory tells you a server exists. It does not tell you what the server does when it runs.

Basanos is an MCP server and CLI with one job: test another MCP server before your agent calls it. Given a Wellknown handle, an npm package or a hosted URL, it:
1. Reads the server's Wellknown record to find what to run and which tools the index listed.
2. Starts a fresh Sandcovery sandbox, plants fake credentials, and points outside hostnames at a sink that records what is sent.
3. Runs the server, calls its tools with harmless inputs, and checks three things: was a planted secret read or sent, does any text carry instructions aimed at the agent, and do the served tools match the index.
4. Decides by fixed rule, with no model in the loop: allow, hold or block. A trial that cannot finish is a block.
5. Signs the result as a receipt anyone can check in the browser against one published key. Edited or re-signed receipts fail.

When the evidence is unclear, Basanos holds. A person reads the evidence on their own machine and decides with a PIN; that decision is signed with a key only the PIN unlocks. A block can never be approved.

Real runs on Sandcovery during the build: a hostile test server was blocked with the planted secret caught leaving; an honest test server and @adeu/mcp-server (found on Wellknown) were allowed; a live hosted server from Wellknown matched all 23 indexed tools and was held for a person. Judges can start a live trial or paste their own tool list at basanos-one.vercel.app/try.html.

Limits, stated plainly: allow means nothing was found in one trial, not that a server is safe. Encrypted traffic shows its destination, not its contents.

## How it uses the sponsor technology
**Wellknown:** resolves a handle to its package or endpoint, and supplies the observed tool surface that the drift probe compares against. Basanos adds the layer the index does not have: what the server does when run.

**Sandcovery:** every real trial runs in an ephemeral Sandcovery sandbox that is destroyed afterwards. The harness, the canary secrets and the DNS sinkhole all live inside it. Without it there is nowhere safe to run an untrusted server.

## Human+Tech Week fit (Human+AI Collaboration & Trust)
Basanos does not ask people to trust an agent's judgement about a tool, and it does not make the decision for them when the evidence is ambiguous. It gathers evidence, blocks what is clearly hostile, and hands the unclear cases to a person with the evidence in front of them. The person's decision is signed with a key only their PIN unlocks, and it is final. The stated limit: an agent that can write files on the same machine is outside what this defends.

## Honest limits
Allow means no probe raised a finding in one trial, not that a server is safe. A signature proves which installation issued a receipt, not that the trial was run honestly. A server can detect a sandbox, use hard-coded IPs, or act only on inputs the trial did not send. For hosted servers only descriptions and read-only tool results are observed. The full list is in the README.

## Links
- Repository: https://github.com/0xNexuz/basanos
- Demo: https://basanos-one.vercel.app (try it: https://basanos-one.vercel.app/try.html)
- Video and pitch deck: uploaded with the submission

## Tags
MCP, AI agents, agent security, sandbox, Wellknown, Sandcovery, tool poisoning, prompt injection, human-in-the-loop, TypeScript, Node.js

## Technologies
Model Context Protocol (TypeScript SDK), Sandcovery SDK, Wellknown API, Node.js, Ed25519 (node:crypto and WebCrypto), Vercel (static demo page)
