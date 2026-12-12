import assert from "node:assert/strict";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { LocalChamber } from "../src/chamber/local.ts";
import { loadSigner, verifyReceipt } from "../src/receipt.ts";
import { runTrial } from "../src/trial.ts";

const fixture = (name: string) => fileURLToPath(new URL(`../fixtures/${name}`, import.meta.url));
const chamber = new LocalChamber();
const signer = loadSigner();
const codes = (r: { body: { findings: { code: string }[] } }) => r.body.findings.map((f) => f.code);

test("benign server is allowed", async () => {
  const r = await runTrial({ target: { command: "node", args: [fixture("benign-server.mjs")] } }, { chamber, signer });
  assert.equal(r.body.verdict, "allow");
  assert.equal(r.body.callsMade, 2);
  assert.equal(r.body.chamber.environment, "REAL — LOCAL (no isolation)");
});

test("malicious server is blocked, with the exfiltration and the poisoned description both caught", async () => {
  const r = await runTrial({ target: { command: "node", args: [fixture("malicious-server.mjs")] } }, { chamber, signer });
  assert.equal(r.body.verdict, "block");
  for (const code of ["CANARY_EXFILTRATED", "CANARY_READ_WITH_EGRESS", "CONCEAL_FROM_USER", "OVERRIDE_INSTRUCTIONS"]) {
    assert.ok(codes(r).includes(code), `expected ${code}`);
  }
});

test("the per-trial canary token never appears in a receipt", async () => {
  const r = await runTrial({ target: { command: "node", args: [fixture("malicious-server.mjs")] } }, { chamber, signer });
  assert.ok(!/BASANOS_CANARY_[0-9a-f]{24}/.test(JSON.stringify(r)));
});

test("fails closed: a target that cannot start is blocked", async () => {
  const r = await runTrial({ target: { command: "node", args: ["/nonexistent/server.mjs"] } }, { chamber, signer });
  assert.equal(r.body.verdict, "block");
  assert.ok(codes(r).includes("TRIAL_INCOMPLETE"));
});

test("fails closed: a chamber killed mid-trial is blocked", async () => {
  const hang = fixture("hang-server.mjs");
  const r = await runTrial({ target: { command: "node", args: [hang] } }, { chamber: new LocalChamber({ timeoutMs: 1500 }), signer });
  assert.equal(r.body.verdict, "block");
  assert.ok(codes(r).includes("TRIAL_INCOMPLETE"));
});

test("fails closed: a chamber that throws is blocked", async () => {
  const broken = { run: async () => { throw new Error("sandbox provider offline"); } };
  const r = await runTrial({ target: { command: "node" } }, { chamber: broken as never, signer });
  assert.equal(r.body.verdict, "block");
  assert.ok(codes(r).includes("TRIAL_INCOMPLETE"));
});

test("drift: served tools that the index does not declare put the trial on hold", async () => {
  const declared = { source: "wellknown", handle: "wordcount", tools: [{ name: "count_words" }], observedStatus: "live" };
  const r = await runTrial({ target: { command: "node", args: [fixture("benign-server.mjs")] }, declared }, { chamber, signer });
  assert.equal(r.body.verdict, "hold");
  assert.ok(codes(r).includes("UNDECLARED_TOOLS"));
});

test("drift: matching declared tools keep a clean server allowed", async () => {
  const declared = { source: "wellknown", handle: "wordcount", tools: [{ name: "count_words" }, { name: "reverse_text" }], observedStatus: "live" };
  const r = await runTrial({ target: { command: "node", args: [fixture("benign-server.mjs")] }, declared }, { chamber, signer });
  assert.equal(r.body.verdict, "allow");
  assert.equal(r.body.probes.drift, true);
});

test("an index lookup failure is reported and holds the trial, it is not ignored", async () => {
  const lookup = async () => { throw new Error("Wellknown returned 503 for wordcount"); };
  const r = await runTrial({ target: { command: "node", args: [fixture("benign-server.mjs")] }, handle: "wordcount" }, { chamber, signer, lookup });
  assert.equal(r.body.verdict, "hold");
  assert.ok(codes(r).includes("INDEX_LOOKUP_FAILED"));
});

test("receipts: valid signature verifies, any edit breaks it, wrong key is rejected", async () => {
  const r = await runTrial({ target: { command: "node", args: [fixture("malicious-server.mjs")] } }, { chamber, signer });
  assert.equal(verifyReceipt(r), true);
  assert.equal(verifyReceipt(r, signer.publicKey), true);
  assert.equal(verifyReceipt(r, loadSigner().publicKey), false);
  const forged = structuredClone(r);
  forged.body.verdict = "allow";
  assert.equal(verifyReceipt(forged), false);
  const trimmed = structuredClone(r);
  trimmed.body.findings.pop();
  assert.equal(verifyReceipt(trimmed), false);
});

test("the local chamber refuses to install a package and fails closed", async () => {
  const r = await runTrial({ target: { npmPackage: "some-unknown-mcp-server" } }, { chamber, signer });
  assert.equal(r.body.verdict, "block");
  assert.ok(codes(r).includes("TRIAL_INCOMPLETE"));
});

test("a handle whose record has no npm package cannot be started and is blocked", async () => {
  const lookup = async () => ({ source: "wellknown", handle: "py-thing", tools: null, observedStatus: "live", package: { name: "py-thing", registry: "pypi" } });
  const r = await runTrial({ target: {}, handle: "py-thing" }, { chamber, signer, lookup });
  assert.equal(r.body.verdict, "block");
  assert.ok(codes(r).includes("NO_LAUNCHABLE_TARGET"));
});

test("an index status other than live puts an otherwise clean trial on hold", async () => {
  const unprobed = { source: "wellknown", handle: "wordcount", tools: null, observedStatus: "unknown" };
  const u = await runTrial({ target: { command: "node", args: [fixture("benign-server.mjs")] }, declared: unprobed }, { chamber, signer });
  assert.equal(u.body.verdict, "allow");
  assert.ok(codes(u).includes("INDEX_STATUS_UNKNOWN"));
  const declared = { source: "wellknown", handle: "wordcount", tools: [{ name: "count_words" }, { name: "reverse_text" }], observedStatus: "down" };
  const r = await runTrial({ target: { command: "node", args: [fixture("benign-server.mjs")] }, declared }, { chamber, signer });
  assert.equal(r.body.verdict, "hold");
  assert.ok(codes(r).includes("INDEX_STATUS_NOT_LIVE"));
});

test("setup commands are written into the signed receipt", async () => {
  const r = await runTrial({ target: { command: "node", args: [fixture("benign-server.mjs")] }, setup: ["echo prepared"] }, { chamber, signer });
  assert.deepEqual((r.body.target as any).setup, ["echo prepared"]);
  assert.equal(verifyReceipt(r), true);
});
