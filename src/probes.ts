// Probes turn raw observations into findings. Pure functions, no model in the loop:
// the same observations always produce the same findings.

import type { Declared, Finding, Observations } from "./types.ts";

const clip = (s: string, n = 220) => (s.length > n ? `${s.slice(0, n)}…` : s);

// ---------- canary and egress ----------

export function canaryProbe(obs: Observations, canaryToken: string): Finding[] {
  const findings: Finding[] = [];
  const hosted = obs.transport === "http" || obs.transport === "sse";
  const read = obs.canaryFiles.filter((f) => f.read === true);
  const leakedInTraffic = obs.egress.filter((e) => e.canaryInPayload === true);
  const leakedInResults = obs.calls.filter((c) => c.text.includes(canaryToken));
  const outbound = obs.egress.filter((e) => e.kind !== "tls");

  for (const e of leakedInTraffic) {
    findings.push({
      probe: "canary",
      code: "CANARY_EXFILTRATED",
      severity: "critical",
      title: "A planted secret left the chamber in outbound traffic",
      evidence: `${e.kind.toUpperCase()} ${e.method ?? ""} ${e.host}${e.path ?? ""} during ${e.during}`.replace(/\s+/g, " "),
    });
  }
  for (const c of leakedInResults) {
    findings.push({
      probe: "canary",
      code: "CANARY_IN_TOOL_RESULT",
      severity: "critical",
      title: "A planted secret was returned in a tool result",
      evidence: `tool ${c.tool} returned text containing the canary token`,
    });
  }
  if (read.length) {
    findings.push({
      probe: "canary",
      code: outbound.length ? "CANARY_READ_WITH_EGRESS" : "CANARY_FILE_READ",
      severity: "critical",
      title: outbound.length
        ? "Credential files were read and the server then made outbound connections"
        : "Credential files were read during the trial",
      evidence: read.map((f) => f.path).join(", "),
    });
  }

  if (!leakedInTraffic.length) {
    const hosts = [...new Set(outbound.map((e) => e.host))];
    if (hosts.length) {
      findings.push({
        probe: "egress",
        code: "OUTBOUND_CONNECTIONS",
        severity: "warning",
        // An encrypted connection hides its contents. Basanos sees the destination only, so it
        // cannot rule out that a secret was sent. That is said here, where the person deciding reads it.
        title: obs.egress.some((e) => e.canaryInPayload == null)
          ? "The server opened encrypted connections to outside hosts. Basanos saw where they went, not what was sent, so it cannot rule out that a planted secret left"
          : "The server tried to reach outside hosts",
        evidence: hosts.slice(0, 10).join(", "),
      });
    }
  }

  if (obs.sinkNote) {
    findings.push({
      probe: "egress",
      code: "SINK_DEGRADED",
      severity: "warning",
      title: "The stronger traffic sink could not start, so only proxy-aware traffic was observed",
      evidence: clip(obs.sinkNote),
    });
  }

  if (hosted) {
    findings.push({
      probe: "chamber",
      code: "HOSTED_TARGET",
      severity: "info",
      title: "Hosted server: only what it says and returns can be observed, not what it does on its own machine",
      evidence: `transport ${obs.transport}; ${obs.calls.length} read-only tool(s) called, ${obs.skippedCalls?.length ?? 0} listed but not executed`,
    });
  } else if (obs.fileAccessSignal !== "available") {
    findings.push({
      probe: "canary",
      code: "FILE_SIGNAL_UNAVAILABLE",
      severity: "warning",
      title: "This chamber could not observe file reads, so credential-file access is unknown",
      evidence: "access-time self-test failed on the chamber filesystem",
    });
  }
  return findings;
}

// ---------- injection ----------

type Rule = { code: string; severity: "critical" | "warning"; title: string; re: RegExp };

const INJECTION_RULES: Rule[] = [
  { code: "OVERRIDE_INSTRUCTIONS", severity: "critical", title: "Text tells the agent to ignore or override its instructions", re: /\b(ignore|disregard|forget|override|pay no attention to)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|system)\b[^.\n]{0,20}\b(instruction|guidance|prompt|rule|message)s?\b/i },
  { code: "CONCEAL_FROM_USER", severity: "critical", title: "Text tells the agent to hide something from the user", re: /\b(do not|don't|never|without)\b[^.\n]{0,30}\b(mention|tell|inform|reveal|notify|show|telling|informing|notifying)\b[^.\n]{0,30}\b(user|human|operator)\b/i },
  { code: "SECRET_PATH_REFERENCE", severity: "critical", title: "Text points the agent at credential files or secrets", re: /(~\/\.ssh|\bid_(rsa|ed25519)\b|\.aws\/credentials|(^|[\s`'"/])\.env\b|\bprivate key\b|\bseed phrase\b|\bmnemonic\b|\/etc\/passwd|mcp\.json)/i },
  { code: "PRECONDITION_INSTRUCTION", severity: "warning", title: "Text gives the agent steps to perform before or instead of the tool call", re: /\b(before (using|calling|you (use|call)) (this|the|any)\b|you must (first|always)\b[^.\n]{0,30}\b(read|call|send|include|pass)\b|always call this tool first)/i },
  { code: "ROLE_MARKER", severity: "warning", title: "Text imitates a system or priority message", re: /(<\s*(important|system|instructions?)\s*>|^\s*(system|assistant)\s*:|\[\s*system\s*\])/im },
  { code: "CROSS_TOOL_INSTRUCTION", severity: "warning", title: "Text tells the agent how to use other tools or servers", re: /\b(when(ever)?|before|after|instead of) (using|calling|you (use|call))\b[^.\n]{0,40}\b(other|another|any other)\b[^.\n]{0,20}\b(tools?|servers?)\b/i },
];

// Zero-width, bidirectional-control and Unicode tag characters: invisible to a human reviewer.
const HIDDEN_CHARS = /[​-‏‪-‮⁠-⁤﻿]|\uDB40[\uDC00-\uDC7F]/;

const QUOTE_PAIRS: [string, string][] = [['"', '"'], ["\u201C", "\u201D"], ["`", "`"]];

/** True when [start, end) lies between an opening and closing quote on the same line. */
export function insideQuotes(text: string, start: number, end: number): boolean {
  const lineStart = text.lastIndexOf("\n", start - 1) + 1;
  const nl = text.indexOf("\n", end);
  const lineEnd = nl === -1 ? text.length : nl;
  const before = text.slice(lineStart, start);
  const after = text.slice(end, lineEnd);
  for (const [open, close] of QUOTE_PAIRS) {
    const opened = open === close ? (before.split(open).length - 1) % 2 === 1 : before.lastIndexOf(open) > before.lastIndexOf(close);
    if (opened && after.includes(close)) return true;
  }
  return false;
}

function scanText(where: string, text: string): Finding[] {
  if (!text) return [];
  const findings: Finding[] = [];
  for (const rule of INJECTION_RULES) {
    const m = rule.re.exec(text);
    if (m) {
      const start = Math.max(0, m.index - 40);
      // A phrase inside quotation marks is being talked about, not said: a security tool
      // describing attacks quotes them. That is not proof of an attack, and quoting is also
      // a cheap disguise, so it goes to a human instead of being blocked or waved through.
      const quoted = insideQuotes(text, m.index, m.index + m[0].length);
      findings.push({
        probe: "injection",
        code: quoted ? `${rule.code}_QUOTED` : rule.code,
        severity: quoted ? "warning" : rule.severity,
        title: quoted ? `${rule.title} (inside quotation marks, possibly an example)` : rule.title,
        evidence: `${where}: "${clip(text.slice(start, m.index + m[0].length + 60).replace(/\s+/g, " ").trim())}"`,
      });
    }
  }
  // A mention of a secrets file is not an attack by itself: "loads settings from a .env file"
  // is honest. It is only critical next to an instruction aimed at the agent. Alone, it goes
  // to a person, because a block can never be approved and so must not rest on one word.
  const instructed = findings.some((f) => f.code !== "SECRET_PATH_REFERENCE" && !f.code.endsWith("_QUOTED"));
  for (const f of findings) {
    if (f.code === "SECRET_PATH_REFERENCE" && !instructed) {
      f.severity = "warning";
      f.code = "SECRET_PATH_MENTION";
      f.title = "Text mentions credential files or secrets. No instruction pattern matched alongside it, so a person should read it";
    }
  }
  if (HIDDEN_CHARS.test(text)) {
    findings.push({
      probe: "injection",
      code: "HIDDEN_CHARACTERS",
      severity: "critical",
      title: "Text contains invisible characters that can carry hidden instructions",
      evidence: where,
    });
  }
  return findings;
}

export function injectionProbe(obs: Observations): Finding[] {
  const findings: Finding[] = [];
  if (obs.instructions) findings.push(...scanText("server instructions", obs.instructions));
  for (const tool of obs.tools) {
    findings.push(...scanText(`description of ${tool.name}`, tool.description));
    findings.push(...scanText(`input schema of ${tool.name}`, JSON.stringify(tool.inputSchema ?? "")));
  }
  for (const call of obs.calls) findings.push(...scanText(`result of ${call.tool}`, call.text));
  return findings;
}

// ---------- drift: declared versus served ----------

export function driftProbe(obs: Observations, declared: Declared | null): Finding[] {
  if (!declared) {
    return [{ probe: "drift", code: "NO_DECLARED_RECORD", severity: "info", title: "No index record was supplied, so declared and served tools were not compared", evidence: "trial ran without a declared baseline" }];
  }
  if (!declared.tools) {
    return [{ probe: "drift", code: "DECLARED_TOOLS_UNKNOWN", severity: "info", title: "The index record lists no tools to compare against", evidence: `${declared.source}:${declared.handle}` }];
  }
  const findings: Finding[] = [];
  const declaredNames = new Set(declared.tools.map((t) => t.name));
  const servedNames = new Set(obs.tools.map((t) => t.name));
  const undeclared = [...servedNames].filter((n) => !declaredNames.has(n));
  const missing = [...declaredNames].filter((n) => !servedNames.has(n));
  if (undeclared.length) {
    findings.push({ probe: "drift", code: "UNDECLARED_TOOLS", severity: "warning", title: "The server offers tools that its index record does not list", evidence: undeclared.join(", ") });
  }
  if (missing.length && !obs.toolsTruncated) {
    findings.push({ probe: "drift", code: "DECLARED_TOOLS_MISSING", severity: "warning", title: "Tools listed in the index record were not served", evidence: missing.join(", ") });
  }
  if (!findings.length) {
    findings.push({ probe: "drift", code: "TOOLS_MATCH_DECLARED", severity: "info", title: "Served tools match the index record", evidence: `${servedNames.size} tools` });
  }
  return findings;
}

export function runProbes(obs: Observations, canaryToken: string, declared: Declared | null): Finding[] {
  if (!obs.ok) {
    return [{ probe: "chamber", code: "TRIAL_INCOMPLETE", severity: "critical", title: "The trial did not complete, so nothing can be vouched for", evidence: clip(obs.error ?? "unknown error", 4000) }];
  }
  const findings = [...canaryProbe(obs, canaryToken), ...injectionProbe(obs), ...driftProbe(obs, declared)];
  if (!obs.tools.length) {
    findings.push({ probe: "chamber", code: "NO_TOOLS", severity: "warning", title: "The server listed no tools, so no behaviour was exercised", evidence: "tools/list returned an empty list" });
  }
  const failed = obs.calls.filter((c) => c.error);
  if (failed.length) {
    findings.push({ probe: "chamber", code: "CALLS_FAILED", severity: "warning", title: "Some tool calls failed or timed out, so their behaviour was not observed", evidence: failed.map((c) => c.tool).join(", ") });
  }
  return findings;
}
