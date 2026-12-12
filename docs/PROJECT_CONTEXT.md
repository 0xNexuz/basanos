# Project context: Basanos

- **Event:** Agent Stack 48 (lablab). Build window Fri Dec 11 17:00 to Sun Dec 13 17:00 CET (same clock time in Lagos). Track 02.
- **Direction:** APPROVED Dec 10. Sandbox trial of unknown MCP servers before first use.
- **Prizes targeted:** Wellknown, Sandcovery, Human+Tech Week (Human+AI Collaboration & Trust), main pool.

## State (Fri Dec 11, evening)

- VERIFIED locally: harness, three probes, fixed-rule verdict, Ed25519 receipts, CLI, stdio MCP server. `npm test` 18/18.
- UNVERIFIED: Sandcovery chamber, Wellknown lookup, DNS sinkhole end to end.
- NOT IMPLEMENTED: approval page, hosted deployment, remote MCP targets.
- Git: github.com/0xNexuz/basanos, branch main.

## Next authorized actions (in order)

1. Run `npm run trial:sandcovery -- node /root/basanos/...` with a real key; fix the chamber until it produces a receipt. (P0)
2. Confirm the Wellknown record shape from one live response; adjust `src/wellknown.ts`. (P0)
3. Trial one real server found on Wellknown. (P0)
4. Approval page for `hold`, and hosting. (P1)
5. Claim Basanos on Wellknown; full README. (P2)
6. Demo video, cover image, slides, submission. (P0, Sunday)

## Decisions

- Verdict has no model in the decision path.
- Fail closed everywhere: incomplete trial is a block.
- Canary token is scrubbed from receipts.
- Commits must not be authored by or co-credited to an AI assistant.

## Open questions

- Does the default Sandcovery image ship Node and allow binding port 53 as root?
- Does the create call accept `egress` in the shape the sandbox object returns?
- LabLab rule book: team size, pre-existing code.
