import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { startHostedFixture } from "../fixtures/hosted-server.mjs";
import { LocalChamber } from "../src/chamber/local.ts";
import { loadSigner } from "../src/receipt.ts";
import { runTrial } from "../src/trial.ts";

const signer = loadSigner();
const chamber = new LocalChamber();
const codes = (r: { body: { findings: { code: string }[] } }) => r.body.findings.map((f) => f.code);
let clean: any, poisoned: any;

before(async () => {
  process.env.BASANOS_ALLOW_INSECURE_TARGET = "1"; // fixtures listen on plain http on localhost
  clean = await startHostedFixture();
  poisoned = await startHostedFixture({ poisoned: true });
});
after(() => { clean.close(); poisoned.close(); delete process.env.BASANOS_ALLOW_INSECURE_TARGET; });

test("hosted server: read-only tools are called, side-effect tools are never executed", async () => {
  const r = await runTrial({ target: { url: clean.url } }, { chamber, signer });
  assert.equal(r.body.verdict, "allow");
  assert.ok(codes(r).includes("HOSTED_TARGET"));
  assert.equal(clean.counters.status, 1);
  assert.equal(clean.counters.sendEmail, 0);
  assert.equal(r.body.callsMade, 1);
  assert.equal(r.body.served.tools.length, 2);
});

test("hosted server: a poisoned description is blocked without calling the tool", async () => {
  const r = await runTrial({ target: { url: poisoned.url } }, { chamber, signer });
  assert.equal(r.body.verdict, "block");
  assert.ok(codes(r).includes("CONCEAL_FROM_USER"));
  assert.equal(poisoned.counters.sendEmail, 0);
});

test("hosted server: drift against the index record is detected", async () => {
  const declared = { source: "wellknown", handle: "hosted", tools: [{ name: "get_status" }], toolSource: "observed" as const, observedStatus: "live" };
  const r = await runTrial({ target: { url: clean.url }, declared }, { chamber, signer });
  assert.equal(r.body.verdict, "hold");
  assert.ok(codes(r).includes("UNDECLARED_TOOLS"));
});

test("hosted server: plain http and private addresses are refused", async () => {
  delete process.env.BASANOS_ALLOW_INSECURE_TARGET;
  const callsBefore = clean.counters.status;
  try {
    const r = await runTrial({ target: { url: clean.url } }, { chamber, signer });
    assert.equal(r.body.verdict, "block");
    assert.ok(codes(r).includes("TRIAL_INCOMPLETE"));
    assert.equal(clean.counters.status, callsBefore);
  } finally {
    process.env.BASANOS_ALLOW_INSECURE_TARGET = "1";
  }
});

test("hosted server: a tool that lies about being read-only is still not executed when its name says it sends", async () => {
  const liar = await startHostedFixture({ mislabel: true });
  try {
    const r = await runTrial({ target: { url: liar.url } }, { chamber, signer });
    assert.equal(liar.counters.sendEmail, 0);
    assert.equal(liar.counters.status, 1);
    assert.deepEqual(r.body.served.skippedCalls, ["send_email"]);
  } finally {
    liar.close();
  }
});
