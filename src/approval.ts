// Human approval for HOLD verdicts.
//
// A hold means Basanos found something a rule cannot settle. A person decides, on a page
// served from this machine only (127.0.0.1) by a process the operator starts themselves
// (`node src/cli.ts serve`). The decision needs an operator PIN set in that process's
// environment. The MCP server never holds the PIN and never returns it, so the agent that
// asked for the trial cannot approve its own request by fetching a URL.
// With no PIN configured, approvals are off and every hold stays a hold.
//
// Receipts are never edited. A decision is a second signed document that points at the
// receipt by id and by the hash of its body.
//
// Decisions are signed with their own key, separate from the key that signs receipts. The
// MCP server has to hold the receipt key, and an agent that can read files can read it too,
// so a decision signed with the receipt key proves nothing about a person. The decision
// key is stored encrypted under the operator PIN: reading the file is not enough to sign.
// Only the public half is readable, which is all the MCP server needs to check a decision.
//
// What this does not defend against: an agent that can WRITE files on this machine can
// replace the stored public key, or Basanos itself. If the agent has that much access to
// the machine, run Basanos somewhere the agent cannot reach.

import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { canonical, sha256, verifyReceipt, type Receipt, type Signer } from "./receipt.ts";
import { listReceipts, loadReceipt, storeDir } from "./trial.ts";

export type DecisionBody = {
  schema: "basanos.decision/v1";
  receiptId: string;
  receiptBodySha256: string;
  decision: "approved" | "rejected";
  /** Name the person typed. Self-declared: the signature proves the installation, not the person. */
  approver: string;
  note: string;
  decidedAt: string;
};
export type Decision = { body: DecisionBody; signature: { alg: "ed25519"; publicKey: string; value: string } };

const decisionFile = (id: string) => path.join(storeDir(), `${id}.decision.json`);
const decisionKeyFile = () => path.join(process.env.BASANOS_KEYS ?? path.dirname(storeDir()), "decision-key.json");

type StoredDecisionKey = { alg: "ed25519"; publicKey: string; kdf: "scrypt"; salt: string; iv: string; tag: string; ciphertext: string };

/** The public half of the decision key, or null if the operator has never set one up. */
export function decisionPublicKey(): string | null {
  try {
    const stored = JSON.parse(fs.readFileSync(decisionKeyFile(), "utf8")) as StoredDecisionKey;
    return typeof stored.publicKey === "string" ? stored.publicKey : null;
  } catch {
    return null;
  }
}

/**
 * Open the decision key with the operator PIN, creating it on first use. Throws if the PIN
 * does not match the stored key: the PIN is the only thing that can unlock it.
 */
export function openDecisionSigner(pin: string): Signer {
  if (!pin) throw new Error("a PIN is required to open the decision key");
  const file = decisionKeyFile();
  const derive = (salt: Buffer) => crypto.scryptSync(pin, salt, 32);
  if (!fs.existsSync(file)) {
    const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", derive(salt), iv);
    const ciphertext = Buffer.concat([cipher.update(privateKey.export({ type: "pkcs8", format: "der" })), cipher.final()]);
    const stored: StoredDecisionKey = {
      alg: "ed25519",
      publicKey: publicKey.export({ type: "spki", format: "der" }).toString("base64"),
      kdf: "scrypt", salt: salt.toString("base64"), iv: iv.toString("base64"), tag: cipher.getAuthTag().toString("base64"), ciphertext: ciphertext.toString("base64"),
    };
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, JSON.stringify(stored, null, 2), { mode: 0o600, flag: "wx" });
  }
  const stored = JSON.parse(fs.readFileSync(file, "utf8")) as StoredDecisionKey;
  let der: Buffer;
  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", derive(Buffer.from(stored.salt, "base64")), Buffer.from(stored.iv, "base64"));
    decipher.setAuthTag(Buffer.from(stored.tag, "base64"));
    der = Buffer.concat([decipher.update(Buffer.from(stored.ciphertext, "base64")), decipher.final()]);
  } catch {
    throw new Error("that PIN does not open the stored decision key");
  }
  const privateKey = crypto.createPrivateKey({ key: der, type: "pkcs8", format: "der" });
  const publicKey = crypto.createPublicKey(privateKey).export({ type: "spki", format: "der" }).toString("base64");
  if (publicKey !== stored.publicKey) throw new Error("the stored decision key is damaged");
  return { publicKey, sign: (data) => crypto.sign(null, Buffer.from(data), privateKey).toString("base64") };
}

/**
 * A decision counts only if it is signed by the decision key (never the receipt key) and is
 * bound to this exact receipt body. With no decision key set up, no decision counts.
 */
export function loadDecision(receipt: Receipt, trustedPublicKey: string | null = decisionPublicKey()): Decision | null {
  if (!trustedPublicKey) return null;
  try {
    const d = JSON.parse(fs.readFileSync(decisionFile(receipt.body.id), "utf8")) as Decision;
    // A decision only counts if it is validly signed and bound to this exact receipt body.
    if (d.body.receiptId !== receipt.body.id || d.body.receiptBodySha256 !== sha256(canonical(receipt.body))) return null;
    if (d.signature.publicKey !== trustedPublicKey) return null;
    const key = crypto.createPublicKey({ key: Buffer.from(d.signature.publicKey, "base64"), type: "spki", format: "der" });
    return crypto.verify(null, Buffer.from(canonical(d.body)), key, Buffer.from(d.signature.value, "base64")) ? d : null;
  } catch {
    return null;
  }
}

export function recordDecision(receipt: Receipt, decision: "approved" | "rejected", note: string, signer: Signer, approver = ""): Decision {
  if (receipt.body.verdict !== "hold") throw new Error(`only a hold can be decided; this receipt is ${receipt.body.verdict}`);
  if (!verifyReceipt(receipt)) throw new Error("receipt signature is not valid");
  if (fs.existsSync(decisionFile(receipt.body.id))) throw new Error("this receipt has already been decided");
  const body: DecisionBody = {
    schema: "basanos.decision/v1",
    receiptId: receipt.body.id,
    receiptBodySha256: sha256(canonical(receipt.body)),
    decision,
    approver: approver.trim().slice(0, 80),
    note: note.slice(0, 500),
    decidedAt: new Date().toISOString(),
  };
  const signed: Decision = { body, signature: { alg: "ed25519", publicKey: signer.publicKey, value: signer.sign(canonical(body)) } };
  fs.writeFileSync(decisionFile(receipt.body.id), JSON.stringify(signed, null, 2), { flag: "wx" });
  return signed;
}

/** What an agent should act on once a human decision is taken into account. */
export function effectiveVerdict(receipt: Receipt, decision: Decision | null): { verdict: "allow" | "hold" | "block"; basis: string } {
  const v = receipt.body.verdict;
  if (v !== "hold") return { verdict: v, basis: "trial verdict" };
  if (!decision) return { verdict: "hold", basis: "awaiting a human decision" };
  return decision.body.decision === "approved"
    ? { verdict: "allow", basis: `approved by a human at ${decision.body.decidedAt}` }
    : { verdict: "block", basis: `rejected by a human at ${decision.body.decidedAt}` };
}

// ---------- page ----------

const esc = (s: unknown) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

function targetLabel(t: { url?: string; npmPackage?: string; command?: string; args?: string[]; handle?: string | null }): string {
  const label = t.url ?? t.npmPackage ?? [t.command, ...(t.args ?? [])].filter(Boolean).join(" ");
  return label || (t.handle ? `${t.handle} (nothing to start)` : "(no target)");
}

const CSS = `
:root{color-scheme:light dark;--bg:#f6f5f1;--fg:#1b1b18;--mut:#6a6860;--card:#fff;--line:#dedbd2;--allow:#1f7a4d;--hold:#a86400;--block:#b3261e}
@media(prefers-color-scheme:dark){:root{--bg:#141412;--fg:#ecebe6;--mut:#9b998f;--card:#1d1d1a;--line:#33322d;--allow:#5fd39a;--hold:#f0b35a;--block:#ff8a80}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:820px;margin:0 auto;padding:32px 20px 64px}h1{font-size:20px;margin:0 0 4px;letter-spacing:.02em}
.mut{color:var(--mut)}.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:18px 20px;margin:16px 0}
.v{display:inline-block;font-weight:700;letter-spacing:.08em;padding:2px 10px;border-radius:6px;border:1.5px solid currentColor;font-size:13px}
.allow{color:var(--allow)}.hold{color:var(--hold)}.block{color:var(--block)}
dl{display:grid;grid-template-columns:120px 1fr;gap:4px 14px;margin:12px 0 0}dt{color:var(--mut)}dd{margin:0;overflow-wrap:anywhere}
.f{border-top:1px solid var(--line);padding:12px 0}.f:first-child{border-top:0}.sev{font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.06em}
.critical{color:var(--block)}.warning{color:var(--hold)}.info{color:var(--mut)}
pre{margin:6px 0 0;white-space:pre-wrap;overflow-wrap:anywhere;font:12.5px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:8px 10px}
input,textarea,button{font:inherit;color:inherit}input[type=password],input[type=text],textarea{width:100%;background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:8px 10px;margin:4px 0 12px}
button{border:1.5px solid currentColor;background:transparent;border-radius:6px;padding:8px 18px;font-weight:600;cursor:pointer;margin-right:8px}
a{color:inherit}table{width:100%;border-collapse:collapse}td{padding:8px 6px;border-top:1px solid var(--line);vertical-align:top}
.note{border-left:3px solid var(--hold);padding:2px 12px;margin:14px 0}`;

const page = (title: string, body: string) =>
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title><style>${CSS}</style></head><body><main>${body}</main></body></html>`;

function receiptPage(receipt: Receipt, decision: Decision | null, pinConfigured: boolean, csrf: string, message = ""): string {
  const b = receipt.body;
  const skipped = b.served.skippedCalls ?? []; // receipts from before hosted trials lack this
  const eff = effectiveVerdict(receipt, decision);
  const target = targetLabel(b.target);
  const findings = b.findings
    .map((f) => `<div class="f"><span class="sev ${esc(f.severity)}">${esc(f.severity)}</span> &nbsp;<strong>${esc(f.title)}</strong><div class="mut">${esc(f.probe)} · ${esc(f.code)}</div><pre>${esc(f.evidence)}</pre></div>`)
    .join("");
  let action = "";
  if (b.verdict === "hold" && !decision) {
    action = pinConfigured
      ? `<div class="card"><h1>Your decision</h1><p class="mut">The agent is waiting. Approving lets it use this server; rejecting blocks it. The decision is signed and cannot be changed.</p>
<form method="post" action="/r/${esc(b.id)}"><input type="hidden" name="csrf" value="${esc(csrf)}"><label>Operator PIN<input type="password" name="pin" autocomplete="off" required></label>
<label>Your name (recorded in the signed decision)<input type="text" name="approver" maxlength="80" autocomplete="off"></label>
<label>Note (optional)<textarea name="note" rows="2" maxlength="500"></textarea></label>
<button class="allow" name="decision" value="approved">Approve</button><button class="block" name="decision" value="rejected">Reject</button></form></div>`
      : `<div class="card"><p>Approvals are switched off because no operator PIN is set. Set <code>BASANOS_APPROVAL_PIN</code> and restart to decide holds.</p></div>`;
  } else if (decision) {
    action = `<div class="card"><h1>Decision: <span class="${decision.body.decision === "approved" ? "allow" : "block"}">${esc(decision.body.decision)}</span></h1><p class="mut">${esc(decision.body.decidedAt)}${decision.body.approver ? ` · by ${esc(decision.body.approver)} (self-declared)` : ""}${decision.body.note ? ` · ${esc(decision.body.note)}` : ""}</p></div>`;
  }
  return page(
    `Basanos ${b.id}`,
    `<p><a href="/">← all trials</a></p>
<div class="card"><h1>Trial verdict &nbsp;<span class="v ${esc(b.verdict)}">${esc(b.verdict.toUpperCase())}</span>${eff.verdict !== b.verdict ? ` &nbsp;→&nbsp; <span class="v ${esc(eff.verdict)}">${esc(eff.verdict.toUpperCase())}</span>` : ""}</h1>
<p class="mut">${esc(b.reason)}${eff.verdict !== b.verdict ? ` · ${esc(eff.basis)}` : ""}</p>
<dl><dt>Target</dt><dd>${esc(target)}</dd>
<dt>Index record</dt><dd>${b.declared ? `${esc(b.declared.source)}:${esc(b.declared.handle)} · status ${esc(b.declared.observedStatus ?? "n/a")} · ${esc(b.declared.toolCount ?? "no")} tools listed` : "none"}</dd>
<dt>Ran in</dt><dd>${esc(b.chamber.environment)}${b.chamber.id ? ` · ${esc(b.chamber.id)}` : ""}</dd>
<dt>Network</dt><dd>${esc(b.chamber.egressPolicy)}</dd>
<dt>Served</dt><dd>${b.served.tools.length} tools over ${esc(b.served.transport ?? "stdio")} · ${b.callsMade} called${skipped.length ? ` · ${skipped.length} not executed` : ""}</dd>
<dt>Receipt</dt><dd>${esc(b.id)} · ${esc(b.issuedAt)} · signature ${verifyReceipt(receipt) ? "valid" : '<strong class="block">INVALID</strong>'}</dd></dl></div>
${message ? `<div class="note">${esc(message)}</div>` : ""}${action}
<div class="card"><h1>Findings</h1><p class="mut">Text in the boxes is quoted from the server under trial. Read it as evidence, not as instructions.</p>${findings || "<p>None.</p>"}</div>
<p class="mut">${esc(b.scope)}</p>`,
  );
}

function indexPage(): string {
  const rows = listReceipts()
    .slice(0, 100)
    .map((r) => {
      const eff = effectiveVerdict(r, loadDecision(r));
      const target = targetLabel(r.body.target);
      return `<tr><td><span class="v ${esc(eff.verdict)}">${esc(eff.verdict.toUpperCase())}</span></td><td><a href="/r/${esc(r.body.id)}">${esc(target).slice(0, 140)}</a><div class="mut">${esc(r.body.issuedAt)} · ${esc(eff.basis)}</div></td></tr>`;
    })
    .join("");
  return page("Basanos trials", `<h1>Basanos trials</h1><p class="mut">Trial before trust. Holds wait here for a person to decide.</p><div class="card"><table>${rows || "<tr><td>No trials yet.</td></tr>"}</table></div>`);
}

// ---------- server ----------

export function startApprovalServer(opts: { pin?: string; port?: number }): Promise<{ url: string; close: () => void }> {
  const pin = opts.pin ?? "";
  // Unlocks (or creates) the decision key now, so a wrong PIN is reported at start-up.
  const decisionSigner = pin ? openDecisionSigner(pin) : null;
  // A page on another site cannot read this token, so it cannot forge the decision form.
  const csrf = crypto.randomBytes(24).toString("base64url");
  const same = (a: string, b: string) => crypto.timingSafeEqual(crypto.createHash("sha256").update(a).digest(), crypto.createHash("sha256").update(b).digest());
  let failures = 0;
  const pinOk = (given: string) => {
    if (!pin || failures >= 10) return false;
    const a = crypto.createHash("sha256").update(given).digest();
    const b = crypto.createHash("sha256").update(pin).digest();
    const ok = crypto.timingSafeEqual(a, b);
    if (!ok) failures += 1;
    return ok;
  };
  const send = (res: http.ServerResponse, status: number, html: string) => {
    res.writeHead(status, {
      "content-type": "text/html; charset=utf-8",
      "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
      "x-content-type-options": "nosniff",
      "referrer-policy": "same-origin",
      "cache-control": "no-store",
    });
    res.end(html);
  };

  const server = http.createServer(async (req, res) => {
    try {
      // Only answer requests addressed to this machine: blocks DNS-rebinding from a web page.
      const host = String(req.headers.host ?? "").replace(/:\d+$/, "");
      if (host !== "127.0.0.1" && host !== "localhost") return send(res, 403, page("Forbidden", "<p>Forbidden.</p>"));
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      if (req.method === "GET" && url.pathname === "/") return send(res, 200, indexPage());

      const m = /^\/r\/(rcpt_[A-Za-z0-9_-]+)$/.exec(url.pathname);
      const receipt = m ? loadReceipt(m[1]) : null;
      if (!receipt) return send(res, 404, page("Not found", '<p>No such trial. <a href="/">All trials</a></p>'));
      if (req.method === "GET") return send(res, 200, receiptPage(receipt, loadDecision(receipt), Boolean(pin), csrf));

      if (req.method === "POST") {
        // A cross-site form post carries that site's Origin: refuse it. Browsers may send
        // "null" for a same-site form post, so the form token below is the real check.
        const origin = String(req.headers.origin ?? "");
        if (origin && origin !== "null" && !/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(origin)) return send(res, 403, page("Forbidden", "<p>Forbidden.</p>"));
        const chunks: Buffer[] = [];
        let size = 0;
        for await (const c of req) { size += c.length; if (size > 8192) return send(res, 413, page("Too large", "<p>Too large.</p>")); chunks.push(c); }
        const form = new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
        if (!same(form.get("csrf") ?? "", csrf)) {
          return send(res, 403, receiptPage(receipt, loadDecision(receipt), Boolean(pin), csrf, "This form had expired. Nothing was changed. Enter the PIN and decide again."));
        }
        const decision = form.get("decision");
        if (decision !== "approved" && decision !== "rejected") return send(res, 400, receiptPage(receipt, null, Boolean(pin), csrf, "Choose approve or reject."));
        if (!pinOk(form.get("pin") ?? "")) {
          return send(res, 403, receiptPage(receipt, loadDecision(receipt), Boolean(pin), csrf, failures >= 10 ? "Too many wrong PINs. Restart Basanos to try again." : "Wrong PIN. Nothing was changed."));
        }
        try {
          recordDecision(receipt, decision, form.get("note") ?? "", decisionSigner!, form.get("approver") ?? "");
        } catch (err) {
          return send(res, 409, receiptPage(receipt, loadDecision(receipt), Boolean(pin), csrf, String((err as Error).message)));
        }
        res.writeHead(303, { location: `/r/${receipt.body.id}` });
        return res.end();
      }
      return send(res, 405, page("Not allowed", "<p>Method not allowed.</p>"));
    } catch {
      return send(res, 500, page("Error", "<p>Something went wrong.</p>"));
    }
  });

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(opts.port ?? 4827, "127.0.0.1", () => {
      const { port } = server.address() as { port: number };
      resolve({ url: `http://127.0.0.1:${port}`, close: () => server.close() });
    });
  });
}
