#!/usr/bin/env node
// Copies real Sandcovery receipts (and any human decisions on them) from the local store
// into site/receipts so the public page can show and verify them.
// Keeps the newest completed trial per target. Local-chamber and incomplete trials are skipped,
// and so is any receipt not signed by this installation's stable key: the page trusts exactly
// one published key (site/issuer.json), so a receipt signed by anything else would be rejected.
// Usage: node scripts/publish-receipts.mjs
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const store = process.env.BASANOS_STORE ?? path.join(root, ".basanos", "receipts");
const out = path.join(root, "site", "receipts");

const keyFile = path.join(path.dirname(store), "signing-key.pem");
if (!fs.existsSync(keyFile)) {
  console.error(`No signing key at ${keyFile}. Run a trial first.`);
  process.exit(1);
}
const issuerKey = crypto.createPublicKey(crypto.createPrivateKey(fs.readFileSync(keyFile, "utf8"))).export({ type: "spki", format: "der" }).toString("base64");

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
  .filter((r) => r.signature.publicKey === issuerKey)
  .sort((a, b) => b.body.issuedAt.localeCompare(a.body.issuedAt));

const newest = new Map();
for (const r of receipts) if (!newest.has(label(r.body.target))) newest.set(label(r.body.target), r);

const skipped = fs.readdirSync(store).filter((f) => /^rcpt_[A-Za-z0-9_-]+\.json$/.test(f)).map((f) => JSON.parse(fs.readFileSync(path.join(store, f), "utf8")))
  .filter((r) => r.body.chamber.environment === "REAL — SANDCOVERY" && r.signature.publicKey !== issuerKey).length;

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
const issuerFile = path.join(root, "site", "issuer.json");
const previous = fs.existsSync(issuerFile) ? JSON.parse(fs.readFileSync(issuerFile, "utf8")) : {};
// Decisions are signed with their own key. Publish its public half so the page can check them.
let decisionPublicKey;
try { decisionPublicKey = JSON.parse(fs.readFileSync(path.join(path.dirname(store), "decision-key.json"), "utf8")).publicKey; } catch {}
const published = index.filter((e) => e.decision).map((e) => JSON.parse(fs.readFileSync(path.join(out, e.decision), "utf8")));
const stale = decisionPublicKey ? published.filter((d) => d.signature.publicKey !== decisionPublicKey).length : 0;
fs.writeFileSync(issuerFile, JSON.stringify({ name: previous.name ?? "Basanos demo installation", alg: "ed25519", publicKey: issuerKey, ...(decisionPublicKey ? { decisionPublicKey } : {}) }, null, 2) + "\n");
if (decisionPublicKey) console.log(`Decision key: ${decisionPublicKey}`);
if (stale) console.log(`Note: ${stale} published decision(s) were signed before the separate decision key existed and will show as undecided. Approve a fresh hold to replace them.`);
console.log(`Issuer key: ${issuerKey}`);
if (skipped) console.log(`Skipped ${skipped} Sandcovery receipt(s) signed by an older throwaway key. Rerun those trials to publish them.`);
console.log(`Published ${index.length} receipt(s) to site/receipts:`);
for (const e of index) console.log(`  ${e.receipt}${e.decision ? "  + decision" : ""}  ${e.caption}`);
