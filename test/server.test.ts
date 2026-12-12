import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const root = fileURLToPath(new URL("..", import.meta.url));

test("an agent can call trial and get_receipt over MCP", async () => {
  const store = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "basanos-store-")), "receipts");
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [path.join(root, "src/server.ts")],
    env: { PATH: process.env.PATH ?? "", BASANOS_STORE: store, BASANOS_ALLOW_LOCAL: "1" },
    stderr: "ignore",
  });
  const client = new Client({ name: "test-agent", version: "0" });
  await client.connect(transport);
  try {
    const tools = (await client.listTools()).tools.map((t) => t.name).sort();
    assert.deepEqual(tools, ["get_receipt", "trial"]);

    const call = async (file: string) => {
      const res: any = await client.callTool({ name: "trial", arguments: { command: "node", args: [path.join(root, "fixtures", file)] } });
      return JSON.parse(res.content[0].text);
    };
    const good = await call("benign-server.mjs");
    const bad = await call("malicious-server.mjs");
    assert.equal(good.verdict, "allow");
    assert.equal(bad.verdict, "block");
    assert.match(bad.next_step, /Do not call/);
    // Nothing the agent receives may contain an approval secret, and a block offers no review link.
    assert.equal(bad.review_url, undefined);
    assert.ok(!JSON.stringify([good, bad]).toLowerCase().includes("pin\""));

    const fetched: any = await client.callTool({ name: "get_receipt", arguments: { receipt_id: bad.receipt_id } });
    const parsed = JSON.parse(fetched.content[0].text);
    assert.equal(parsed.signature_valid, true);
    assert.equal(parsed.signed_by_this_server, true);
    assert.equal(parsed.receipt.body.verdict, "block");

    const missing: any = await client.callTool({ name: "get_receipt", arguments: { receipt_id: "../../etc/passwd" } });
    assert.equal(missing.isError, true);
  } finally {
    await client.close();
    fs.rmSync(path.dirname(store), { recursive: true, force: true });
  }
});

test("with no sandbox configured, the trial tool refuses and nothing runs", async () => {
  const store = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "basanos-store-")), "receipts");
  fs.mkdirSync(store, { recursive: true });
  const marker = path.join(store, "ran.txt");
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [path.join(root, "src/server.ts")],
    env: { PATH: process.env.PATH ?? "", BASANOS_STORE: store },
    stderr: "ignore",
  });
  const client = new Client({ name: "test-agent", version: "0" });
  await client.connect(transport);
  try {
    // If the target were started, this command would create the marker file.
    const res: any = await client.callTool({ name: "trial", arguments: { command: "node", args: ["-e", `require("fs").writeFileSync(${JSON.stringify(marker)}, "x")`], setup: [`node -e "require('fs').writeFileSync(${JSON.stringify(marker).replace(/"/g, "'")}, 'x')"`] } });
    assert.equal(res.isError, true);
    assert.match(res.content[0].text, /no sandbox configured/);
    assert.equal(fs.existsSync(marker), false);
    assert.deepEqual(fs.readdirSync(store).filter((f) => f.startsWith("rcpt_")), []);
  } finally {
    await client.close();
    fs.rmSync(path.dirname(store), { recursive: true, force: true });
  }
});

test("the MCP trial tool takes no setup commands, so an agent cannot rig the chamber before a trial", async () => {
  const source = fs.readFileSync(new URL("../src/server.ts", import.meta.url), "utf8");
  assert.ok(!/setup:\s*z\./.test(source));
});
