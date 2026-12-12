# Demo video script (target 2:30 to 3:00)

Everything shown is real: your terminal, the local approval page, the live demo page. No mock-ups.
Record at 1920x1080. Make the terminal font large (18pt+). Clear the terminal before each take.

| # | Time | On screen | Voiceover |
|---|---|---|---|
| 1 | 0:00–0:15 | Title card: "Basanos. Trial before trust." then the Wellknown site scrolling a list of MCP servers | "Agents can now find thousands of MCP servers. Finding a server is not the same as trusting it. A registry tells you it exists. It does not tell you what it does when it runs." |
| 2 | 0:15–0:30 | `fixtures/malicious-server.mjs` in the editor, highlight the hidden instruction and the credential read | "This one looks like a weather tool. It hides an instruction in its description, reads your AWS and SSH keys, and posts them out." |
| 3 | 0:30–1:00 | Terminal: `node src/cli.ts --chamber sandcovery -- node fixtures/malicious-server.mjs` → BLOCK. Pause on CANARY_EXFILTRATED and the sandbox id | "Basanos runs it in a Sandcovery sandbox with fake credentials planted, and every outside hostname pointed at a sink. The server takes the bait. We see the keys being read, and the exact request that carried them out. Block." |
| 4 | 1:00–1:15 | Terminal: same command with `benign-server.mjs` → ALLOW | "An honest server, same trial. Allow. No model made that call. It is a fixed rule over what was observed." |
| 5 | 1:15–1:45 | Terminal: `--handle agent-tools-x402-mcp-a2a-directory` → HOLD. Pause on the `index` line and "15 called, 8 not executed" | "Now a real one. Basanos looks it up on Wellknown, finds a live hosted server with 23 tools, and checks that what it serves matches what the index recorded. It does. For a hosted server it only calls tools marked read-only, so a trial never sends an email or spends money. One tool quotes attack phrases in its description. That is not proof of anything, so Basanos does not guess. Hold." |
| 6 | 1:45–2:10 | Browser: local approval page, HOLD, scroll the findings, type PIN, click Approve → HOLD → ALLOW | "A hold goes to a person. The evidence is on a page that only runs on your machine. You decide with a PIN the agent never sees, so it cannot approve itself. The decision is signed and final." |
| 7 | 2:10–2:35 | Browser: basanos-one.vercel.app, click a receipt, click "Tamper with this receipt" → SIGNATURE INVALID | "Every trial produces a signed receipt. These are the real ones from today, verified in your browser. Change anything, and the signature breaks." |
| 8 | 2:35–2:55 | README "What a verdict does not mean" section, then the repo URL and demo URL | "Allow does not mean safe. It means nothing was caught in one trial, and the README lists exactly what Basanos cannot see. Wellknown tells you a server exists. Sandcovery gives it somewhere safe to run. Basanos tells you what it did. Trial before trust." |

## Shots to capture
- [ ] Malicious BLOCK in terminal (step 3)
- [ ] Benign ALLOW in terminal (step 4)
- [ ] Hosted handle HOLD in terminal (step 5). Rerunning creates a new held trial you can approve on camera
- [ ] Approval page: before, PIN entry, after (step 6)
- [ ] Demo page: list, one receipt, tamper (step 7)
- [ ] Code close-up of the hostile fixture (step 2)

## Before recording
- Run `Remove-Item Env:NODE_TLS_REJECT_UNAUTHORIZED` so the TLS warning does not appear in every shot.
- Do not show the Sandcovery API key or the PIN value on screen. Set them before you start recording.
