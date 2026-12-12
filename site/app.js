// Receipt viewer and in-browser signature check. No network calls except loading the
// receipt files that ship with this page. All receipt text is inserted with textContent,
// never as HTML, because some of it is quoted from untrusted servers.

const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = text; return n; };

// Must match canonical() in src/receipt.ts exactly: sorted keys, undefined dropped.
function canonical(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v) ?? "null";
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  return "{" + Object.keys(v).sort().filter((k) => v[k] !== undefined).map((k) => JSON.stringify(k) + ":" + canonical(v[k])).join(",") + "}";
}
const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const sha256 = async (s) => hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));

async function verify(doc) {
  try {
    if (doc?.signature?.alg !== "ed25519") return false;
    const key = await crypto.subtle.importKey("spki", b64(doc.signature.publicKey), { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, b64(doc.signature.value), new TextEncoder().encode(canonical(doc.body)));
  } catch (err) {
    return err?.name === "NotSupportedError" ? null : false; // null: this browser lacks Ed25519
  }
}

// A decision counts only if it is validly signed by the same key as the receipt and is
// bound to this exact receipt body.
async function decisionFor(receipt, decision) {
  if (!decision) return null;
  if (decision.body?.receiptId !== receipt.body.id) return null;
  if (decision.signature?.publicKey !== receipt.signature.publicKey) return null;
  if (decision.body.receiptBodySha256 !== (await sha256(canonical(receipt.body)))) return null;
  return (await verify(decision)) ? decision : null;
}

const targetLabel = (t) => t.url || t.npmPackage || [t.command, ...(t.args || [])].filter(Boolean).join(" ") || (t.handle ? t.handle + " (nothing to start)" : "(no target)");
const sigText = (ok) => (ok === null ? "cannot check in this browser" : ok ? "signature valid" : "SIGNATURE INVALID");
const badge = (v) => el("span", "v " + v, v.toUpperCase());

function effective(receipt, decision) {
  const v = receipt.body.verdict;
  if (v !== "hold" || !decision) return v;
  return decision.body.decision === "approved" ? "allow" : "block";
}

let current = null;

async function show(entry) {
  current = structuredClone(entry);
  await render(current, false);
  $("detail").hidden = false;
  $("detail").scrollIntoView({ behavior: "smooth", block: "start" });
}

async function render(entry, tampered) {
  const { receipt } = entry;
  const b = receipt.body;
  const ok = await verify(receipt);
  const decision = ok ? await decisionFor(receipt, entry.decision) : null;
  const eff = effective(receipt, decision);

  const title = $("d-title");
  title.replaceChildren(el("span", "", "Trial verdict  "), badge(b.verdict));
  if (eff !== b.verdict) title.append(el("span", "", "  →  "), badge(eff));
  $("d-reason").textContent = b.reason + (decision ? ` · ${decision.body.decision} by a person at ${decision.body.decidedAt}` + (decision.body.note ? ` (“${decision.body.note}”)` : "") : "");

  const facts = [
    ["Target", targetLabel(b.target)],
    ["Index record", b.declared ? `${b.declared.source}:${b.declared.handle} · status ${b.declared.observedStatus ?? "n/a"} · ${b.declared.toolCount ?? "no"} tools listed` : "none"],
    ["Ran in", b.chamber.environment + (b.chamber.id ? " · " + b.chamber.id : "")],
    ["Network", b.chamber.egressPolicy],
    ["Served", `${b.served.tools.length} tools over ${b.served.transport ?? "stdio"} · ${b.callsMade} called` + ((b.served.skippedCalls || []).length ? ` · ${b.served.skippedCalls.length} not executed` : "")],
    ["Receipt", `${b.id} · ${b.issuedAt}`],
    ["Signature", sigText(ok)],
  ];
  const dl = $("d-facts");
  dl.replaceChildren();
  for (const [k, v] of facts) {
    const dd = el("dd", k === "Signature" ? (ok ? "allow" : ok === false ? "block" : "") : "", v);
    dl.append(el("dt", "", k), dd);
  }

  const fs = $("d-findings");
  fs.replaceChildren();
  if (!b.findings.length) fs.append(el("p", "mut", "None."));
  for (const f of b.findings) {
    const box = el("div", "f");
    const head = el("div");
    head.append(el("span", "sev " + f.severity, f.severity), el("span", "", "  "), el("strong", "", f.title));
    box.append(head, el("div", "mut", `${f.probe} · ${f.code}`), el("pre", "", f.evidence));
    fs.append(box);
  }
  $("d-scope").textContent = b.scope;
  $("tamper").textContent = tampered ? "Restore the original" : "Tamper with this receipt";
  $("tamper-note").textContent = tampered ? "The verdict was edited to ALLOW and one finding removed. The signature no longer matches." : "Changes the verdict in your browser only, to show what a forged receipt looks like.";
}

$("tamper").addEventListener("click", async () => {
  if (!current) return;
  if (current.tampered) {
    current = structuredClone(current.original);
    return render(current, false);
  }
  const original = structuredClone(current);
  current.receipt.body.verdict = "allow";
  current.receipt.body.reason = "No probe raised a finding under the conditions tested";
  current.receipt.body.findings = current.receipt.body.findings.slice(1);
  current.tampered = true;
  current.original = original;
  render(current, true);
});

$("check").addEventListener("click", async () => {
  const out = $("check-out");
  out.className = "";
  try {
    const doc = JSON.parse($("paste").value);
    const ok = await verify(doc);
    out.textContent = ok === null ? "This browser cannot check Ed25519 signatures." : ok ? `Valid. Verdict ${String(doc.body.verdict ?? doc.body.decision).toUpperCase()}, ${doc.body.id ?? doc.body.receiptId}.` : "Not valid. This receipt was altered or is not a Basanos receipt.";
    out.className = ok ? "allow" : ok === false ? "block" : "mut";
  } catch {
    out.textContent = "That is not valid JSON.";
    out.className = "block";
  }
});

async function load() {
  const list = $("list");
  try {
    const index = await (await fetch("receipts/index.json", { cache: "no-store" })).json();
    const entries = [];
    for (const item of index) {
      const receipt = await (await fetch("receipts/" + item.receipt)).json();
      const decision = item.decision ? await (await fetch("receipts/" + item.decision)).json() : null;
      entries.push({ receipt, decision, caption: item.caption || "" });
    }
    list.replaceChildren();
    for (const entry of entries) {
      const ok = await verify(entry.receipt);
      const decision = ok ? await decisionFor(entry.receipt, entry.decision) : null;
      const eff = effective(entry.receipt, decision);
      const row = el("button", "row");
      row.type = "button";
      const mid = el("span", "t", targetLabel(entry.receipt.body.target));
      mid.append(el("br"), el("span", "s", [entry.caption, entry.receipt.body.chamber.environment, decision ? decision.body.decision + " by a person" : ""].filter(Boolean).join(" · ")));
      row.append(badge(eff), mid, el("span", "sig " + (ok ? "allow" : ok === false ? "block" : "mut"), sigText(ok)));
      row.addEventListener("click", () => show(entry));
      list.append(row);
    }
    if (!entries.length) list.replaceChildren(el("p", "mut", "No receipts published yet."));
  } catch {
    list.replaceChildren(el("p", "mut", "Receipts could not be loaded."));
  }
}
load();
