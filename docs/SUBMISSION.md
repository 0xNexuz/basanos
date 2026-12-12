# Submission text (Agent Stack 48)

## Title
Basanos — trial before trust for MCP servers

## Short description (one line)
Tests an unknown MCP server in a Sandcovery sandbox before your agent uses it, and puts the unclear cases in front of a person whose decision is signed with a key the agent's tools cannot use.

## Track
Track 02: Tools & Toolkits for AI Agents

Also entering: Best Use of Wellknown Technology, Best Use of Sandcovery Technology, Human+Tech Week (Human+AI Collaboration & Trust).

## Long description
Agents can now discover thousands of MCP servers, but discovery is not trust. A registry tells you a server exists and responds. It does not tell you what the server does when it runs.

Basanos is an MCP server with one job: test another MCP server before your agent calls it. Given a Wellknown handle, an npm package or a hosted URL, it:

1. Reads the server's Wellknown record: the tools the index observed and whether it is live.
2. Starts a Sandcovery sandbox, plants fake credentials, and points every outside hostname at a sink that records what is sent.
3. Runs the server, calls its tools with harmless inputs, and checks three things: was a planted secret read or sent, do descriptions or results carry instructions aimed at the agent, and do the served tools match the index record.
4. Decides by fixed rule, with no model in the loop: allow, hold for a person, or block. A trial that cannot finish is a block.
5. Signs the result as an Ed25519 receipt that anyone can check against the installation's published key.

What makes Basanos different is what happens when the evidence is unclear. It does not guess and it does not let the agent decide. A hold goes to a person, who reads the evidence on a page they started themselves and approves or rejects with a PIN. Decisions are signed with their own key, stored encrypted under that PIN; the MCP server can read only its public half. The decision is a second signed document bound to the receipt. A block can never be approved.

Every receipt and decision on the demo page is checked in the browser against one published key. Edit a receipt and it fails. Re-sign the edited receipt with your own key, the way a forger would, and it is rejected too; the page has a button that does exactly that.

Results on real targets, all on Sandcovery during the build window:
- A hostile test server that reads AWS and SSH credentials and posts them out: BLOCK, with the exfiltration captured.
- An honest test server: ALLOW.
- @adeu/mcp-server, found on Wellknown and installed in the sandbox: ALLOW.
- A live hosted server found on Wellknown with 23 tools: all 23 matched the index record, 15 read-only tools were called and 8 were never executed. It was held because one tool quotes attack phrases and one call failed, then approved by a person.

The only block is on our own hostile test server; neither real target did anything hostile.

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
- Video: (add)

## Tags
MCP, AI agents, agent security, sandbox, Wellknown, Sandcovery, tool poisoning, prompt injection, human-in-the-loop, TypeScript, Node.js

## Technologies
Model Context Protocol (TypeScript SDK), Sandcovery SDK, Wellknown API, Node.js, Ed25519 (node:crypto and WebCrypto), Vercel (static demo page)
