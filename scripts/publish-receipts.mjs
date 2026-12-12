#!/usr/bin/env node
// Copies real Sandcovery receipts (and any human decisions on them) from the local store
// into site/receipts so the public page can show and verify them.
// Keeps the newest completed trial per target. Local-chamber and incomplete trials are skipped.
// Usage: node scripts/publish-receipts.mjs
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const store = process.env.BASANOS_STORE ?? path.join(root, ".basanos", "receipts");
const out = path.join(root, "site", "receipts");

const label = (t) => t.url || t.npmPackage || [t.command, ...(t.args || [])].filter(Boolean).join(" ") || "";
const caption = (b) => {
  if (b.declared) return `Found on Wellknown as ${b.declared.handle}`;
  if (/malicious/.test(label(b.target))) return "Hostile test server";
  if (/benign/.test(label(b.target))) return "Honest test server";
  return "";
};

const receipts = fs.readdirSync(store)
  .filter((f) => /^rcpt_[A-Za-z0-9_-]+\.json$/.test(f))
  .map((f) => JSON.parse(fs.readFileSync(path.join(store, f), "utf8")))
  .filter((r) => r.body.chamber.environment === "REAL — SANDCOVERY" && label(r.body.target))
  .filter((r) => !r.body.findings.some((f) => f.code === "TRIAL_INCOMPLETE"))
  .sort((a, b) => b.body.issuedAt.localeCompare(a.body.issuedAt));

const newest = new Map();
for (const r of receipts) if (!newest.has(label(r.body.target))) newest.set(label(r.body.target), r);

fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(out, { recursive: true });
const order = { block: 0, hold: 1, allow: 2 };
const index = [...newest.values()]
  .sort((a, b) => order[a.body.verdict] - order[b.body.verdict] || b.body.issuedAt.localeCompare(a.body.issuedAt))
  .map((r) => {
    const file = `${r.body.id}.json`;
    fs.writeFileSync(path.join(out, file), JSON.stringify(r, null, 2));
    const entry = { receipt: file, caption: caption(r.body) };
    const decision = path.join(store, `${r.body.id}.decision.json`);
    if (fs.existsSync(decision)) {
      fs.copyFileSync(decision, path.join(out, `${r.body.id}.decision.json`));
      entry.decision = `${r.body.id}.decision.json`;
    }
    return entry;
  });
fs.writeFileSync(path.join(out, "index.json"), JSON.stringify(index, null, 2));
console.log(`Published ${index.length} receipt(s) to site/receipts:`);
for (const e of index) console.log(`  ${e.receipt}${e.decision ? "  + decision" : ""}  ${e.caption}`);
