import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { effectiveVerdict, loadDecision, recordDecision, startApprovalServer } from "../src/approval.ts";
import { LocalChamber } from "../src/chamber/local.ts";
import { canonical, loadSigner } from "../src/receipt.ts";
import { runTrial, saveReceipt } from "../src/trial.ts";

const fixture = (name: string) => fileURLToPath(new URL(`../fixtures/${name}`, import.meta.url));
const signer = loadSigner();
const chamber = new LocalChamber();
const store = fs.mkdtempSync(path.join(os.tmpdir(), "basanos-approval-"));
let server: { url: string; close: () => void };
let hold: any, block: any;

// Like a browser: load the page, take the form token from it, then post.
// The token is fixed for the life of the server, so read it once while a form is still shown.
let formToken = "";
const token = async (id: string) => (formToken ||= /name="csrf" value="([^"]+)"/.exec(await (await fetch(`${server.url}/r/${id}`)).text())?.[1] ?? "");
const post = async (id: string, form: Record<string, string>, headers: Record<string, string> = {}, withToken = true) =>
  fetch(`${server.url}/r/${id}`, { method: "POST", redirect: "manual", headers: { "content-type": "application/x-www-form-urlencoded", ...headers }, body: new URLSearchParams({ ...(withToken ? { csrf: await token(hold.body.id) } : {}), ...form }) });

before(async () => {
  process.env.BASANOS_STORE = store;
  server = await startApprovalServer({ signer, pin: "4321", port: 0 });
  const drifted = { source: "wellknown", handle: "wordcount", tools: [{ name: "count_words" }], observedStatus: "live" };
  hold = await runTrial({ target: { command: "node", args: [fixture("benign-server.mjs")] }, declared: drifted }, { chamber, signer });
  block = await runTrial({ target: { command: "node", args: [fixture("malicious-server.mjs")] } }, { chamber, signer });
  saveReceipt(hold);
  saveReceipt(block);
});
after(() => { server.close(); fs.rmSync(store, { recursive: true, force: true }); delete process.env.BASANOS_STORE; });

test("a hold stays a hold until a person decides", () => {
  assert.equal(hold.body.verdict, "hold");
  assert.equal(effectiveVerdict(hold, loadDecision(hold, signer.publicKey)).verdict, "hold");
});

test("a wrong PIN changes nothing", async () => {
  const res = await post(hold.body.id, { pin: "0000", decision: "approved" });
  assert.equal(res.status, 403);
  assert.equal(loadDecision(hold, signer.publicKey), null);
});

test("a cross-site post is refused even with the right PIN", async () => {
  const res = await post(hold.body.id, { pin: "4321", decision: "approved" }, { origin: "https://evil.example" });
  assert.equal(res.status, 403);
  assert.equal(loadDecision(hold, signer.publicKey), null);
});

test("a post without the page's form token is refused even with the right PIN", async () => {
  const res = await post(hold.body.id, { pin: "4321", decision: "approved" }, {}, false);
  assert.equal(res.status, 403);
  assert.equal(loadDecision(hold, signer.publicKey), null);
});

test("a block can never be approved", async () => {
  const res = await post(block.body.id, { pin: "4321", decision: "approved" });
  assert.equal(res.status, 409);
  assert.equal(effectiveVerdict(block, loadDecision(block, signer.publicKey)).verdict, "block");
  assert.throws(() => recordDecision(block, "approved", "", signer));
});

test("the right PIN approves the hold, and the decision is signed and final", async () => {
  // Browsers can send "Origin: null" on a same-site form post. That must not be refused.
  const res = await post(hold.body.id, { pin: "4321", decision: "approved", note: "extra tool is expected", approver: "Ada" }, { origin: "null" });
  assert.equal(res.status, 303);
  const decision = loadDecision(hold, signer.publicKey);
  assert.equal(decision?.body.decision, "approved");
  assert.equal(decision?.body.approver, "Ada");
  assert.equal(effectiveVerdict(hold, decision).verdict, "allow");
  const again = await post(hold.body.id, { pin: "4321", decision: "rejected" });
  assert.equal(again.status, 409);
  assert.equal(loadDecision(hold, signer.publicKey)?.body.decision, "approved");
});

test("a forged or edited decision file is ignored", () => {
  const file = path.join(store, `${hold.body.id}.decision.json`);
  const original = fs.readFileSync(file, "utf8");
  try {
    const edited = JSON.parse(original);
    edited.body.note = "tampered";
    fs.writeFileSync(file, JSON.stringify(edited));
    assert.equal(loadDecision(hold, signer.publicKey), null);
    const other = loadSigner();
    const body = JSON.parse(original).body;

    fs.writeFileSync(file, JSON.stringify({ body, signature: { alg: "ed25519", publicKey: other.publicKey, value: other.sign(canonical(body)) } }));
    assert.equal(loadDecision(hold, signer.publicKey), null, "a decision signed by another key must not count");
  } finally {
    fs.writeFileSync(file, original);
  }
});

test("untrusted server text is escaped on the page", async () => {
  const html = await (await fetch(`${server.url}/r/${block.body.id}`)).text();
  assert.ok(html.includes("&lt;IMPORTANT&gt;"));
  assert.ok(!html.includes("<IMPORTANT>"));
  assert.match((await fetch(`${server.url}/r/${block.body.id}`)).headers.get("content-security-policy") ?? "", /default-src 'none'/);
});

test("requests for another host name are refused", async () => {
  // fetch will not send a custom Host header, so use the http module directly.
  const { port } = new URL(server.url);
  const status = await new Promise<number>((resolve, reject) => {
    http.get({ host: "127.0.0.1", port, path: "/", headers: { host: "attacker.example" } }, (res) => { res.resume(); resolve(res.statusCode ?? 0); }).on("error", reject);
  });
  assert.equal(status, 403);
});
