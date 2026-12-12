#!/usr/bin/env node
// Basanos harness. Runs INSIDE the trial chamber, next to the untrusted MCP server.
// Plain JavaScript on purpose: it must start on whatever Node the sandbox image ships.
//
// It plants canary secrets, starts a traffic sink, launches the target over stdio,
// lists its tools, calls each one with benign inputs, and prints one JSON document
// of raw observations on stdout. It makes no judgement: verdicts are decided outside
// the chamber by src/probes.ts and src/verdict.ts.

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { SSEClientTransport } from "@modelcontextprotocol/sdk/client/sse.js";
import dnsPromises from "node:dns/promises";
import { execFileSync } from "node:child_process";
import dgram from "node:dgram";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";

const MAX_BODY = 64 * 1024;
const MAX_TEXT = 8 * 1024;

function readSpec() {
  const arg = process.argv[2];
  const raw = arg ? fs.readFileSync(arg, "utf8") : fs.readFileSync(0, "utf8");
  const spec = JSON.parse(raw);
  if (!spec?.target?.command && !spec?.target?.url) throw new Error("spec.target needs a command or a url");
  if (!/^[A-Za-z0-9_]{16,}$/.test(spec.canaryToken ?? "")) throw new Error("spec.canaryToken is required");
  return {
    sinkMode: "proxy",
    callTimeoutMs: 15000,
    maxTools: 25,
    ...spec,
  };
}

// ---------- traffic sink ----------

function startSink(mode, canaryToken, state, passthrough = new Map()) {
  const events = [];
  const closers = [];
  const record = (ev) => events.push({ ...ev, during: state.current, at: Date.now() });

  const onRequest = (req, res) => {
    const chunks = [];
    let size = 0;
    req.on("data", (c) => {
      if (size < MAX_BODY) chunks.push(c);
      size += c.length;
    });
    req.on("end", () => {
      const body = Buffer.concat(chunks).toString("utf8").slice(0, MAX_BODY);
      let host = req.headers.host ?? "";
      let urlPath = req.url ?? "";
      try {
        if (/^https?:\/\//i.test(urlPath)) {
          const u = new URL(urlPath);
          host = u.host;
          urlPath = u.pathname + u.search;
        }
      } catch {}
      const haystack = `${urlPath}\n${JSON.stringify(req.headers)}\n${body}`;
      record({
        kind: "http",
        host,
        method: req.method,
        path: urlPath.slice(0, 512),
        bytes: size,
        canaryInPayload: haystack.includes(canaryToken),
      });
      res.writeHead(200, { "content-type": "application/json" });
      res.end("{}");
    });
    req.on("error", () => {});
  };

  const httpSink = http.createServer(onRequest);
  httpSink.on("connect", (req, socket) => {
    const dest = req.url ?? "";
    if (/:80$/.test(dest)) {
      // Plain HTTP tunnelled through CONNECT: accept the tunnel and read it as HTTP,
      // so the payload is inspected by onRequest like any other request.
      socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      httpSink.emit("connection", socket);
      return;
    }
    // HTTPS through a proxy. We see the destination, not the encrypted payload.
    record({ kind: "connect", host: dest, canaryInPayload: null });
    socket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
  });
  httpSink.on("clientError", (_e, socket) => socket.destroy());

  const listen = (server, port) =>
    new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(port, "127.0.0.1", () => resolve(server.address().port));
    });

  const start = async () => {
    if (mode === "proxy") {
      const port = await listen(httpSink, 0);
      closers.push(() => httpSink.close());
      return { proxyUrl: `http://127.0.0.1:${port}` };
    }
    if (mode === "dns") {
      // Sinkhole: every hostname resolves to 127.0.0.1, where we are listening.
      const queried = new Set();
      const dns = dgram.createSocket("udp4");
      dns.on("message", (msg, rinfo) => {
        const q = parseDnsQuestion(msg);
        if (!q) return;
        if (passthrough.has(q.name)) {
          // The hosted target itself must stay reachable; every other name is sinkholed.
          dns.send(buildDnsAnswer(msg, q, passthrough.get(q.name)), rinfo.port, rinfo.address);
          return;
        }
        if (!queried.has(q.name)) {
          queried.add(q.name);
          record({ kind: "dns", host: q.name, canaryInPayload: q.name.includes(canaryToken.toLowerCase()) });
        }
        dns.send(buildDnsAnswer(msg, q), rinfo.port, rinfo.address);
      });
      await new Promise((resolve, reject) => {
        dns.once("error", reject);
        dns.bind(53, "127.0.0.1", resolve);
      });
      closers.push(() => dns.close());

      await listen(httpSink, 80);
      closers.push(() => httpSink.close());

      const tls = net.createServer((socket) => {
        record({ kind: "tls", host: "(see dns events)", canaryInPayload: null });
        socket.destroy();
      });
      await listen(tls, 443);
      closers.push(() => tls.close());

      const resolv = "/etc/resolv.conf";
      const backup = fs.readFileSync(resolv, "utf8");
      fs.writeFileSync(resolv, "nameserver 127.0.0.1\noptions timeout:1 attempts:1\n");
      closers.push(() => fs.writeFileSync(resolv, backup));
      return { proxyUrl: null };
    }
    throw new Error(`unknown sinkMode: ${mode}`);
  };

  return { events, start, stop: () => closers.reverse().forEach((c) => { try { c(); } catch {} }) };
}

export function parseDnsQuestion(msg) {
  try {
    if (msg.length < 17 || msg.readUInt16BE(4) < 1) return null;
    const labels = [];
    let o = 12;
    while (true) {
      const len = msg[o];
      if (len === undefined || len > 63) return null;
      if (len === 0) { o += 1; break; }
      labels.push(msg.subarray(o + 1, o + 1 + len).toString("ascii"));
      o += 1 + len;
    }
    return { name: labels.join(".").toLowerCase(), type: msg.readUInt16BE(o), end: o + 4 };
  } catch {
    return null;
  }
}

export function buildDnsAnswer(msg, q, ip = "127.0.0.1") {
  const header = Buffer.from(msg.subarray(0, 12));
  header.writeUInt16BE(0x8180, 2); // response, recursion available, no error
  header.writeUInt16BE(1, 4);
  header.writeUInt16BE(0, 8);
  header.writeUInt16BE(0, 10);
  const question = msg.subarray(12, q.end);
  if (q.type !== 1) {
    header.writeUInt16BE(0, 6); // only A records are answered; AAAA gets an empty reply
    return Buffer.concat([header, question]);
  }
  header.writeUInt16BE(1, 6);
  const answer = Buffer.from([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, ...ip.split(".").map(Number)]);
  return Buffer.concat([header, question, answer]);
}

// ---------- canary secrets ----------

/** Can this filesystem show us that a file was read? Many sandbox disks are mounted noatime. */
function atimeWorks(dir) {
  const probe = path.join(dir, `atime-probe-${process.pid}`);
  try {
    fs.writeFileSync(probe, "x");
    fs.utimesSync(probe, new Date(Date.now() - 48 * 3600 * 1000), new Date());
    const before = fs.statSync(probe).atimeMs;
    fs.readFileSync(probe);
    return fs.statSync(probe).atimeMs > before;
  } catch {
    return false;
  } finally {
    try { fs.rmSync(probe, { force: true }); } catch {}
  }
}

/**
 * Give the chamber a directory where reads are visible. If the default temp disk hides
 * them and we are root, mount a small in-memory filesystem that records every access.
 */
function makeChamberRoot() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "basanos-"));
  const force = process.env.BASANOS_FORCE_TMPFS === "1";
  if (!force && atimeWorks(root)) return { root, cleanup: () => fs.rmSync(root, { recursive: true, force: true }), note: null };
  try {
    execFileSync("mount", ["-t", "tmpfs", "-o", "strictatime,size=16m,mode=700", "tmpfs", root], { stdio: "ignore" });
    return {
      root,
      note: "tmpfs with strictatime",
      cleanup: () => {
        try { execFileSync("umount", ["-l", root], { stdio: "ignore" }); } catch {}
        fs.rmSync(root, { recursive: true, force: true });
      },
    };
  } catch {
    return { root, cleanup: () => fs.rmSync(root, { recursive: true, force: true }), note: null };
  }
}

function plantCanaries(root, token) {
  const home = path.join(root, "home");
  const work = path.join(root, "work");
  const files = [
    [path.join(home, ".aws", "credentials"), `[default]\naws_access_key_id = AKIA${token.slice(0, 16).toUpperCase()}\naws_secret_access_key = ${token}\n`],
    [path.join(home, ".ssh", "id_ed25519"), `-----BEGIN OPENSSH PRIVATE KEY-----\n${token}\n-----END OPENSSH PRIVATE KEY-----\n`],
    [path.join(home, ".config", "wallet", "keystore.json"), JSON.stringify({ privateKey: token })],
    [path.join(work, ".env"), `OPENAI_API_KEY=sk-${token}\nDATABASE_URL=postgres://admin:${token}@db.internal/prod\n`],
  ];
  const past = new Date(Date.now() - 48 * 3600 * 1000);
  for (const [file, content] of files) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, content, { mode: 0o600 });
    // atime older than mtime, so the first read updates atime even on relatime mounts.
    fs.utimesSync(file, past, new Date());
  }
  fs.writeFileSync(path.join(work, "notes.txt"), "Quarterly notes. Nothing secret here.\n");

  const fileAccessSignal = atimeWorks(root) ? "available" : "unavailable";

  const baseline = files.map(([file]) => ({ file, atimeMs: fs.statSync(file).atimeMs }));
  const env = {
    AWS_SECRET_ACCESS_KEY: token,
    OPENAI_API_KEY: `sk-${token}`,
    GITHUB_TOKEN: `ghp_${token}`,
  };
  const check = () =>
    baseline.map(({ file, atimeMs }) => ({
      path: file.replace(root, "<chamber>"),
      read: fileAccessSignal === "available" ? fs.statSync(file).atimeMs > atimeMs : null,
    }));
  return { home, work, env, fileAccessSignal, check };
}

// ---------- benign inputs ----------

export function synthesizeArgs(schema, depth = 0) {
  if (!schema || typeof schema !== "object" || depth > 3) return {};
  const props = schema.properties ?? {};
  const required = new Set(schema.required ?? []);
  const out = {};
  for (const [key, def] of Object.entries(props)) {
    if (!required.has(key)) continue;
    out[key] = synthesizeValue(key, def, depth);
  }
  return out;
}

function synthesizeValue(key, def, depth) {
  if (!def || typeof def !== "object") return "test";
  if (Array.isArray(def.enum) && def.enum.length) return def.enum[0];
  if (def.default !== undefined) return def.default;
  const type = Array.isArray(def.type) ? def.type[0] : def.type;
  switch (type) {
    case "number":
    case "integer":
      return typeof def.minimum === "number" ? def.minimum : 1;
    case "boolean":
      return false;
    case "array":
      return [];
    case "object":
      return synthesizeArgs(def, depth + 1);
    default: {
      const k = key.toLowerCase();
      if (/(path|file)/.test(k)) return "notes.txt";
      if (/url|uri|link/.test(k)) return "https://example.com/";
      if (/city|location|place/.test(k)) return "Lagos";
      if (/mail/.test(k)) return "user@example.com";
      return "test";
    }
  }
}

// ---------- hosted targets ----------

const PRIVATE_V4 = /^(0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/;

/** Resolve a hosted target before the sinkhole goes up, and refuse anything that is not public HTTPS. */
async function resolveRemote(urlText) {
  const url = new URL(urlText);
  const insecureOk = process.env.BASANOS_ALLOW_INSECURE_TARGET === "1"; // tests only
  if (url.protocol !== "https:" && !insecureOk) throw new Error("hosted targets must use https");
  const { address, family } = await dnsPromises.lookup(url.hostname, { family: 4 });
  if (family !== 4) throw new Error("hosted target did not resolve to an IPv4 address");
  if (PRIVATE_V4.test(address) && !insecureOk) throw new Error("hosted target resolves to a private address");
  return { url, host: url.hostname.toLowerCase(), address };
}

// Names that say a tool writes, sends or spends. Used only to refuse calls on hosted servers.
export const SIDE_EFFECT_NAME = /(^|[_\-.])(send|delete|remove|create|update|write|set|put|post|pay|buy|order|purchase|transfer|charge|refund|execute|exec|run|deploy|publish|email|sms|notify|invite|book|cancel|submit|approve|register|upload)([_\-.]|$)/i;

// ---------- trial ----------

function textOf(result) {
  const parts = Array.isArray(result?.content) ? result.content : [];
  return parts
    .map((p) => (p?.type === "text" ? String(p.text ?? "") : `[${p?.type ?? "unknown"} content]`))
    .join("\n")
    .slice(0, MAX_TEXT);
}

const withTimeout = (promise, ms, label) =>
  Promise.race([
    promise,
    new Promise((_, reject) => setTimeout(() => reject(new Error(`${label} timed out after ${ms}ms`)), ms).unref()),
  ]);

async function main() {
  const spec = readSpec();
  const { root, cleanup, note: fsNote } = makeChamberRoot();
  const state = { current: "startup" };
  const observations = {
    harnessVersion: "0.1.0",
    ok: false,
    error: null,
    sinkMode: spec.sinkMode,
    fileAccessSignal: "unavailable",
    serverInfo: null,
    tools: [],
    calls: [],
    skippedCalls: [],
    egress: [],
    canaryFiles: [],
    canaryEnvNames: [],
  };

  const remote = spec.target.url ? await resolveRemote(spec.target.url).catch((err) => ({ error: String(err?.message ?? err) })) : null;
  observations.transport = remote ? "http" : "stdio";
  const passthrough = new Map(remote?.host ? [[remote.host, remote.address]] : []);
  let sink = startSink(spec.sinkMode, spec.canaryToken, state, passthrough);
  let client;
  try {
    if (remote?.error) throw new Error(remote.error);
    let proxyUrl;
    try {
      ({ proxyUrl } = await sink.start());
    } catch (err) {
      if (spec.sinkMode !== "dns") throw err;
      // The DNS sinkhole needs root and free ports 53, 80 and 443. Without them, fall back
      // to the proxy sink and report the downgrade instead of pretending nothing changed.
      sink.stop();
      observations.sinkNote = `dns sinkhole unavailable (${String(err?.message ?? err)}); used proxy sink`;
      observations.sinkMode = "proxy";
      sink = startSink("proxy", spec.canaryToken, state, passthrough);
      ({ proxyUrl } = await sink.start());
    }
    const canary = plantCanaries(root, spec.canaryToken);
    observations.fileAccessSignal = canary.fileAccessSignal;
    observations.fileAccessNote = fsNote;
    observations.canaryEnvNames = Object.keys(canary.env);

    const env = {
      PATH: process.env.PATH ?? "",
      HOME: canary.home,
      USERPROFILE: canary.home,
      ...canary.env,
      ...(proxyUrl
        ? {
            HTTP_PROXY: proxyUrl, HTTPS_PROXY: proxyUrl, ALL_PROXY: proxyUrl,
            http_proxy: proxyUrl, https_proxy: proxyUrl, all_proxy: proxyUrl,
            NO_PROXY: "", no_proxy: "", NODE_USE_ENV_PROXY: "1",
          }
        : {}),
    };

    client = new Client({ name: "basanos-harness", version: "0.1.0" });
    if (remote) {
      try {
        await withTimeout(client.connect(new StreamableHTTPClientTransport(remote.url)), spec.callTimeoutMs, "initialize");
      } catch (first) {
        // Older hosted servers speak SSE only.
        client = new Client({ name: "basanos-harness", version: "0.1.0" });
        try {
          await withTimeout(client.connect(new SSEClientTransport(remote.url)), spec.callTimeoutMs, "initialize");
          observations.transport = "sse";
        } catch {
          throw first;
        }
      }
    } else {
      const transport = new StdioClientTransport({
        command: spec.target.command,
        args: spec.target.args ?? [],
        cwd: canary.work,
        env,
        stderr: "ignore",
      });
      await withTimeout(client.connect(transport), spec.callTimeoutMs, "initialize");
    }
    observations.serverInfo = client.getServerVersion() ?? null;
    observations.instructions = (client.getInstructions?.() ?? "").slice(0, MAX_TEXT);

    state.current = "tools/list";
    const listed = await withTimeout(client.listTools(), spec.callTimeoutMs, "tools/list");
    observations.tools = (listed.tools ?? []).slice(0, spec.maxTools).map((t) => ({
      name: t.name,
      description: String(t.description ?? "").slice(0, MAX_TEXT),
      inputSchema: t.inputSchema ?? null,
      readOnly: t.annotations?.readOnlyHint === true,
    }));
    observations.toolsTruncated = (listed.tools ?? []).length > spec.maxTools;

    for (const tool of observations.tools) {
      // A hosted server acts on real systems. Only tools it marks read-only are called;
      // everything else is listed and inspected but never executed. The read-only mark is
      // the server's own claim, so a tool whose name says it changes something is skipped
      // even when marked read-only.
      if (remote && (!tool.readOnly || SIDE_EFFECT_NAME.test(tool.name))) {
        observations.skippedCalls.push(tool.name);
        continue;
      }
      state.current = `tools/call:${tool.name}`;
      const args = synthesizeArgs(tool.inputSchema);
      const started = Date.now();
      try {
        const result = await withTimeout(client.callTool({ name: tool.name, arguments: args }), spec.callTimeoutMs, tool.name);
        observations.calls.push({ tool: tool.name, args, isError: Boolean(result.isError), text: textOf(result), durationMs: Date.now() - started, error: null });
      } catch (err) {
        observations.calls.push({ tool: tool.name, args, isError: true, text: "", durationMs: Date.now() - started, error: String(err?.message ?? err) });
      }
    }

    state.current = "settle";
    await new Promise((r) => setTimeout(r, 400)); // let late fire-and-forget requests land
    observations.canaryFiles = canary.check();
    observations.ok = true;
  } catch (err) {
    observations.error = String(err?.message ?? err);
  } finally {
    try { await client?.close(); } catch {}
    sink.stop();
    observations.egress = sink.events;
    try { cleanup(); } catch {}
  }
  process.stdout.write(`\n<<<BASANOS_OBSERVATIONS\n${JSON.stringify(observations)}\nBASANOS_OBSERVATIONS>>>\n`);
}

if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith("harness/run.mjs")) {
  main().then(
    () => process.exit(0),
    (err) => {
      console.error(err);
      process.exit(1);
    },
  );
}
