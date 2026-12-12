# Project context: Basanos

- **Event:** Agent Stack 48 (lablab). Build window Fri Dec 11 17:00 to Sun Dec 13 17:00 CET (same clock time in Lagos). Track 02.
- **Direction:** APPROVED Dec 10. Sandbox trial of unknown MCP servers before first use.
- **Prizes targeted:** Wellknown, Sandcovery, Human+Tech Week (Human+AI Collaboration & Trust), main pool.

## State (Sat Dec 12, midday)

- VERIFIED by tests (36): harness, probes, verdict, receipts, MCP server, hosted trials, approval page.
- VERIFIED live on Sandcovery (EC2 sandbox): malicious BLOCK, benign ALLOW, npm package via Wellknown handle `adeu`, hosted server via handle `agent-tools-x402-mcp-a2a-directory`.
- First real-world false positive found and fixed: a hosted scanner that quotes attack phrases was blocked; quoted phrases now go to a human as a hold.
- VERIFIED live: hosted handle held, then approved by a person on the local page (signed decision). Demo page live at https://basanos-one.vercel.app (Vercel project basanos, root directory site, deploys on push to main) with 4 real receipts.
- NOT DONE: approval flow driven from a live agent session, Wellknown claim, final README pass, video, cover image, slides, submission.

## Next authorized actions (in order)

1. Rerun the hosted handle on Sandcovery and confirm HOLD, then approve it on the local page. (P0)
2. Public demo page with real receipts and an in-browser signature check. (P0, submission needs a URL)
3. Full README pass, architecture diagram. (P1)
4. Claim Basanos on Wellknown. (P2)
5. Demo video, cover image, slides, submission. (P0, Sunday)

## Decisions

- Verdict has no model in the decision path.
- Fail closed everywhere: incomplete trial is a block.
- Canary token is scrubbed from receipts.
- Commits must not be authored by or co-credited to an AI assistant.

## Open questions

- Does the default Sandcovery image ship Node and allow binding port 53 as root?
- Does the create call accept `egress` in the shape the sandbox object returns?
- LabLab rule book: team size, pre-existing code.
