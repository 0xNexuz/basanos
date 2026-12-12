// Basanos site script. One file for every page; each page runs only its own part.
// No network calls except loading files that ship with this site. All receipt text is
// inserted with textContent, never as HTML, because some of it is quoted from untrusted servers.

document.documentElement.classList.add("js");
const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = text; return n; };

// ---------- shared chrome: menu and scroll reveal ----------

const menu = document.querySelector(".menu");
const nav = $("nav");
if (menu && nav) {
  const set = (open) => { nav.classList.toggle("open", open); menu.setAttribute("aria-expanded", String(open)); };
  menu.addEventListener("click", () => set(!nav.classList.contains("open")));
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") set(false); });
  document.addEventListener("click", (e) => { if (!nav.contains(e.target) && !menu.contains(e.target)) set(false); });
}

function observeReveals(root = document) {
  const items = root.querySelectorAll(".reveal:not(.in)");
  if (!("IntersectionObserver" in window)) { items.forEach((n) => n.classList.add("in")); return; }
  const io = new IntersectionObserver((entries) => {
    for (const e of entries) if (e.isIntersecting) { e.target.classList.add("in"); io.unobserve(e.target); }
  }, { rootMargin: "0px 0px -8% 0px", threshold: 0.08 });
  items.forEach((n) => io.observe(n));
}
observeReveals();

// ---------- receipts ----------

// Must match canonical() in src/receipt.ts exactly: sorted keys, undefined dropped.
function canonical(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v) ?? "null";
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  return "{" + Object.keys(v).sort().filter((k) => v[k] !== undefined).map((k) => JSON.stringify(k) + ":" + canonical(v[k])).join(",") + "}";
}
const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const toB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const sha256 = async (s) => hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));

// The key this site trusts. It is published in issuer.json and in the repository README.
// A signature only counts if it was made with THIS key: anyone can sign an edited receipt
// with a key of their own, and such a receipt is internally consistent but not ours.
let ISSUER = null;
const loadIssuer = async () => (ISSUER ??= await (await fetch("issuer.json", { cache: "no-store" })).json());

// "issuer": signed by the published key. "foreign": a valid signature by some other key,
// not trusted. "invalid": altered or malformed. "unsupported": browser lacks Ed25519.
async function check(doc) {
  try {
    if (doc?.signature?.alg !== "ed25519") return "invalid";
    const key = await crypto.subtle.importKey("spki", b64(doc.signature.publicKey), { name: "Ed25519" }, false, ["verify"]);
    const ok = await crypto.subtle.verify({ name: "Ed25519" }, key, b64(doc.signature.value), new TextEncoder().encode(canonical(doc.body)));
    if (!ok) return "invalid";
    return ISSUER && doc.signature.publicKey === ISSUER.publicKey ? "issuer" : "foreign";
  } catch (err) {
    return err?.name === "NotSupportedError" ? "unsupported" : "invalid";
  }
}

// A decision counts only if it is signed by the published key and bound to this exact receipt body.
async function decisionFor(receipt, decision) {
  if (!decision || decision.body?.receiptId !== receipt.body.id) return null;
  if (decision.body.receiptBodySha256 !== (await sha256(canonical(receipt.body)))) return null;
  return (await check(decision)) === "issuer" ? decision : null;
}

const SIG = {
  issuer: ["signed by the Basanos key", "allow"],
  foreign: ["SIGNED BY ANOTHER KEY: NOT TRUSTED", "block"],
  invalid: ["SIGNATURE INVALID", "block"],
  unsupported: ["cannot check in this browser", "mut"],
};
const targetLabel = (t) => t.url || t.npmPackage || [t.command, ...(t.args || [])].filter(Boolean).join(" ") || (t.handle ? t.handle + " (nothing to start)" : "(no target)");
const badge = (v) => el("span", "v " + v, v.toUpperCase());
const effective = (receipt, decision) => {
  const v = receipt.body.verdict;
  if (v !== "hold" || !decision) return v;
  return decision.body.decision === "approved" ? "allow" : "block";
};

const ID = /^rcpt_[A-Za-z0-9_-]+$/;
async function loadIndex() {
  await loadIssuer();
  const index = await (await fetch("receipts/index.json", { cache: "no-store" })).json();
  return index.filter((i) => ID.test(String(i.receipt).replace(/\.json$/, "")));
}
async function loadEntry(item) {
  const receipt = await (await fetch("receipts/" + item.receipt)).json();
  const decision = item.decision ? await (await fetch("receipts/" + item.decision)).json() : null;
  return { receipt, decision, caption: item.caption || "" };
}

// ---------- list (home and trials pages) ----------

async function initList() {
  const list = $("list");
  if (!list) return;
  try {
    let index = await loadIndex();
    const limit = Number(list.dataset.limit || 0);
    if (limit) index = index.slice(0, limit);
    const rows = [];
    for (const item of index) {
      const entry = await loadEntry(item);
      const status = await check(entry.receipt);
      const decision = status === "issuer" ? await decisionFor(entry.receipt, entry.decision) : null;
      const row = el("a", "row");
      row.href = "receipt.html?id=" + encodeURIComponent(entry.receipt.body.id);
      const mid = el("span", "t", targetLabel(entry.receipt.body.target));
      mid.append(el("span", "s", [entry.caption, entry.receipt.body.chamber.environment, decision ? decision.body.decision + " by a person" : ""].filter(Boolean).join(" · ")));
      row.append(badge(effective(entry.receipt, decision)), mid, el("span", "sig " + SIG[status][1], SIG[status][0]), el("span", "go", "→"));
      rows.push(row);
    }
    list.replaceChildren(...(rows.length ? rows : [el("p", "mut", "No receipts published yet.")]));
  } catch {
    list.replaceChildren(el("p", "mut", "Receipts could not be loaded."));
  }
}

// ---------- one receipt ----------

let current = null;

async function render(entry, tampered) {
  const { receipt } = entry;
  const b = receipt.body;
  const status = await check(receipt);
  const decision = status === "issuer" ? await decisionFor(receipt, entry.decision) : null;
  const eff = effective(receipt, decision);

  const title = $("d-title");
  title.replaceChildren(el("span", "", targetLabel(b.target)), badge(b.verdict));
  if (eff !== b.verdict) title.append(el("span", "", "→"), badge(eff));
  $("d-reason").textContent = b.reason + (decision ? ` · ${decision.body.decision} by ${decision.body.approver ? decision.body.approver + " (self-declared)" : "a person"} at ${decision.body.decidedAt}` + (decision.body.note ? ` (“${decision.body.note}”)` : "") : "");
  document.title = `${b.verdict.toUpperCase()} · ${targetLabel(b.target)} — Basanos`;

  const facts = [
    ["Signature", SIG[status][0]],
    ["Index record", b.declared ? `${b.declared.source}:${b.declared.handle} · status ${b.declared.observedStatus ?? "n/a"} · ${b.declared.toolCount ?? "no"} tools listed` : "none"],
    ["Ran in", b.chamber.environment + (b.chamber.id ? " · " + b.chamber.id : "")],
    ["Network", b.chamber.egressPolicy],
    ["Served", `${b.served.tools.length} tools over ${b.served.transport ?? "stdio"} · ${b.callsMade} called` + ((b.served.skippedCalls || []).length ? ` · ${b.served.skippedCalls.length} not executed` : "")],
    ["Receipt", `${b.id} · ${b.issuedAt}`],
  ];
  const dl = $("d-facts");
  dl.replaceChildren();
  for (const [k, v] of facts) dl.append(el("dt", "", k), el("dd", k === "Signature" ? SIG[status][1] : "", v));
  if (tampered) { dl.parentElement.classList.remove("flash"); void dl.parentElement.offsetWidth; dl.parentElement.classList.add("flash"); }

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
  $("tamper").textContent = tampered ? "Restore the original" : "Edit this receipt";
  $("forge").hidden = Boolean(tampered);
  $("tamper-note").textContent =
    tampered === "forged" ? "The verdict was changed to ALLOW and the receipt was re-signed with a brand new key made in your browser. The signature is mathematically valid, but it is not the Basanos key, so the receipt is rejected."
    : tampered ? "The verdict was changed to ALLOW and one finding removed. The signature no longer matches."
    : "Both buttons change the receipt in your browser only. The first edits it. The second edits it and re-signs it with a new key, the way a forger would.";
}

async function initReceipt() {
  if (!$("d-title")) return;
  const id = new URLSearchParams(location.search).get("id") || "";
  try {
    if (!ID.test(id)) throw new Error("bad id");
    const item = (await loadIndex()).find((i) => i.receipt === id + ".json");
    if (!item) throw new Error("not published");
    current = await loadEntry(item);
    await render(current, false);
  } catch {
    $("d-title").textContent = "No such trial";
    $("d-reason").textContent = "This receipt is not published here.";
    $("detail").hidden = true;
    return;
  }

  $("tamper").addEventListener("click", async () => {
    if (current.tampered) { current = structuredClone(current.original); return render(current, false); }
    const original = structuredClone(current);
    current.receipt.body.verdict = "allow";
    current.receipt.body.reason = "No probe raised a finding under the conditions tested";
    current.receipt.body.findings = current.receipt.body.findings.slice(1);
    current.tampered = true;
    current.original = original;
    render(current, true);
  });

  // What a forger would do: edit the receipt, then sign the edited version with their own key.
  $("forge").addEventListener("click", async () => {
    if (current.tampered) return;
    const original = structuredClone(current);
    try {
      const body = current.receipt.body;
      body.verdict = "allow";
      body.reason = "No probe raised a finding under the conditions tested";
      body.findings = [];
      const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
      current.receipt.signature = {
        alg: "ed25519",
        publicKey: toB64(await crypto.subtle.exportKey("spki", pair.publicKey)),
        value: toB64(await crypto.subtle.sign({ name: "Ed25519" }, pair.privateKey, new TextEncoder().encode(canonical(body)))),
      };
      current.tampered = "forged";
      current.original = original;
      render(current, "forged");
    } catch {
      current = original;
      $("tamper-note").textContent = "This browser cannot create Ed25519 keys, so the forgery demo is unavailable here.";
    }
  });
}

// ---------- check a receipt ----------

async function initVerify() {
  if (!$("check")) return;
  try {
    await loadIssuer();
    $("issuer-key").textContent = ISSUER.publicKey;
  } catch {
    $("issuer-key").textContent = "could not be loaded";
  }
  $("check").addEventListener("click", async () => {
    const out = $("check-out");
    out.className = "";
    try {
      const doc = JSON.parse($("paste").value);
      const status = await check(doc);
      out.textContent = {
        issuer: `Signed by the Basanos key published on this page. Verdict ${String(doc.body?.verdict ?? doc.body?.decision).toUpperCase()}, ${doc.body?.id ?? doc.body?.receiptId}.`,
        foreign: "Rejected. The signature is valid, but it was made with a different key from the one published here. Anyone can sign an edited receipt with their own key. If this came from your own Basanos installation, check it against your own key instead (node src/cli.ts key).",
        invalid: "Rejected. This receipt was altered after signing, or is not a Basanos receipt.",
        unsupported: "This browser cannot check Ed25519 signatures.",
      }[status];
      out.className = SIG[status][1];
    } catch {
      out.textContent = "That is not valid JSON.";
      out.className = "block";
    }
  });
  $("sample").addEventListener("click", async () => {
    try {
      const index = await loadIndex();
      $("paste").value = JSON.stringify(await (await fetch("receipts/" + index[0].receipt)).json(), null, 2);
      $("check-out").textContent = "Loaded a real receipt. Change any character in it, then check.";
      $("check-out").className = "mut";
    } catch {
      $("check-out").textContent = "A sample could not be loaded.";
    }
  });
}

initList();
initReceipt();
initVerify();
