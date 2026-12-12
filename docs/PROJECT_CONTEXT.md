# Project context: Basanos

- **Event:** Agent Stack 48 (lablab). Build window Fri Dec 11 17:00 to Sun Dec 13 17:00 CET (same clock time in Lagos). Track 02.
- **Direction:** APPROVED Dec 10. Sandbox trial of unknown MCP servers before first use.
- **Prizes targeted:** Wellknown, Sandcovery, Human+Tech Week (Human+AI Collaboration & Trust), main pool.

## State (Sat Dec 12, afternoon)

- VERIFIED by tests (38): harness, probes, verdict, receipts, MCP server, hosted trials, approval page.
- VERIFIED live on Sandcovery: hostile fixture BLOCK, honest fixture ALLOW, npm package via Wellknown handle `adeu`, hosted server via handle `agent-tools-x402-mcp-a2a-directory` (HOLD, approved by a person).
- Demo page live at https://basanos-one.vercel.app (Vercel project basanos, root directory site, deploys on push to main). Receipts are checked against one published key (site/issuer.json).
- Cover image and pitch deck exist outside the repo.
- An independent review on Dec 12 found: a forgeable browser check (fixed), an unsafe default chamber in the MCP server (fixed), the PIN in the agent config example (fixed), several overstated claims (corrected), and at least six other entries with the same sandbox idea. Positioning now leads with signed human decisions and checkable receipts.
- NOT DONE: rerun and republish the two fixture receipts with the stable key; MCP server inside a real agent app; more Wellknown handles; demo video; submission.

## Next authorized actions (in order)

1. Rerun both fixtures on Sandcovery, run scripts/publish-receipts.mjs, push. (P0)
2. Record the demo video. (P0, required)
3. Use Basanos from a real agent app and capture it. (P1)
4. Trial more live Wellknown handles and publish. (P1)
5. Submit on lablab with video, deck and cover. (P0)

## Decisions

- Verdict has no model in the decision path.
- Fail closed everywhere: incomplete trial is a block.
- Canary token is scrubbed from receipts.
- Commits must not be authored by or co-credited to an AI assistant.

## Open questions

- Does the default Sandcovery image ship Node and allow binding port 53 as root?
- Does the create call accept `egress` in the shape the sandbox object returns?
- LabLab rule book: team size, pre-existing code.
