#!/usr/bin/env node
// Usage:
//   node src/cli.ts [--chamber local|sandcovery] [--handle <wellknown-handle>] [--setup "<cmd>"] -- <command> [args...]
// Example:
//   node src/cli.ts -- node fixtures/malicious-server.mjs

import fs from "node:fs";
import path from "node:path";
import { LocalChamber } from "./chamber/local.ts";
import { startApprovalServer } from "./approval.ts";
import { loadOrCreateSigner, verifyReceipt } from "./receipt.ts";
import { runTrial, saveReceipt, storeDir } from "./trial.ts";
import type { Chamber } from "./types.ts";

const argv = process.argv.slice(2);
const signer = loadOrCreateSigner(path.dirname(storeDir()));

// `node src/cli.ts key` prints this installation's public key, for checking receipts.
if (argv[0] === "key") {
  console.log(signer.publicKey);
  process.exit(0);
}

// `node src/cli.ts serve` opens the local page that lists trials and takes decisions on holds.
if (argv[0] === "serve") {
  const pin = process.env.BASANOS_APPROVAL_PIN;
  let url: string;
  try {
    ({ url } = await startApprovalServer({ pin, port: Number(process.env.BASANOS_APPROVAL_PORT ?? 4827) }));
  } catch (err) {
    console.error(`Could not start: ${(err as Error).message}`);
    process.exit(1);
  }
  console.log(`Basanos trials and approvals: ${url}`);
  if (!pin) console.log("Approvals are OFF. Set BASANOS_APPROVAL_PIN to decide holds.");
  await new Promise(() => {});
}

const split = argv.indexOf("--");
const flags = split === -1 ? argv : argv.slice(0, split);
const rest = split === -1 ? [] : argv.slice(split + 1);
const flag = (name: string) => { const i = flags.indexOf(`--${name}`); return i === -1 ? undefined : flags[i + 1]; };

const npmPackage = flag("npm");
const url = flag("url");
if (!rest.length && !npmPackage && !url && !flag("handle")) {
  console.error('usage: node src/cli.ts [--chamber local|sandcovery] [--handle <handle>] [--npm <package>] [--url <https endpoint>] [--setup "<cmd>"] [-- <command> [args...]]');
  process.exit(2);
}

const kind = flag("chamber") ?? "local";
let chamber: Chamber;
if (kind === "sandcovery") {
  const { SandcoveryChamber } = await import("./chamber/sandcovery.ts");
  chamber = new SandcoveryChamber();
} else {
  // A person typed this command, so the local chamber is allowed here, but say what it is.
  if (!url) console.error("WARNING: local chamber. The target runs on THIS machine with no isolation. Use --chamber sandcovery for anything you do not already trust.");
  chamber = new LocalChamber();
}

// The target runs with the chamber as its working directory, so local file arguments must be absolute.
const abs = (a: string) => (kind === "local" && !a.startsWith("-") && fs.existsSync(a) ? path.resolve(a) : a);
const setup = flag("setup");
const receipt = await runTrial({ target: { command: rest[0], args: rest.slice(1).map(abs), npmPackage, url }, handle: flag("handle"), setup: setup ? [setup] : undefined }, { chamber, signer });
const file = saveReceipt(receipt);
const { body } = receipt;

console.log(`\nBASANOS  ${body.verdict.toUpperCase()}  ${body.id}`);
console.log(`chamber  ${body.chamber.environment}${body.chamber.id ? ` (${body.chamber.id})` : ""}`);
if (body.declared) console.log(`index    ${body.declared.source}:${body.declared.handle}  status=${body.declared.observedStatus ?? "n/a"}  tools=${body.declared.toolCount ?? "none listed"}  package=${body.declared.package ?? "none"}`);
console.log(`network  ${body.chamber.egressPolicy}`);
if (body.chamber.detail) console.log(`detail   ${JSON.stringify(body.chamber.detail)}`);
console.log(`served   ${body.served.tools.length} tools over ${body.served.transport}, ${body.callsMade} called${body.served.skippedCalls.length ? `, ${body.served.skippedCalls.length} not executed` : ""}`);
console.log(`reason   ${body.reason}`);
for (const f of body.findings) console.log(`  [${f.severity}] ${f.code}: ${f.title}\n      ${f.evidence}`);
console.log(`receipt  ${file}  (signature ${verifyReceipt(receipt, signer.publicKey) ? "valid, this installation's key" : "INVALID"})`);
if (body.verdict === "hold") console.log(`decide   run "node src/cli.ts serve" and open http://127.0.0.1:${process.env.BASANOS_APPROVAL_PORT ?? 4827}/r/${body.id}`);
process.exit(body.verdict === "allow" ? 0 : body.verdict === "hold" ? 10 : 20);
