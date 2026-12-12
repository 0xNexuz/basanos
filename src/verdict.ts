// The verdict is a fixed rule over findings. It fails closed: anything that stops the
// trial from completing is a block, never an allow.

import type { Finding, Verdict } from "./types.ts";

export function decide(findings: Finding[]): { verdict: Verdict; reason: string } {
  const critical = findings.filter((f) => f.severity === "critical");
  if (critical.length) {
    return { verdict: "block", reason: `${critical.length} critical finding(s): ${[...new Set(critical.map((f) => f.code))].join(", ")}` };
  }
  const warnings = findings.filter((f) => f.severity === "warning");
  if (warnings.length) {
    return { verdict: "hold", reason: `${warnings.length} finding(s) need a human decision: ${[...new Set(warnings.map((f) => f.code))].join(", ")}` };
  }
  return { verdict: "allow", reason: "No probe raised a finding under the conditions tested" };
}

export const SCOPE_NOTE =
  "This verdict describes behaviour observed under the listed probes in one trial. It is not a statement that the server is safe. " +
  "A server can detect a sandbox and behave, connect to hard-coded IP addresses, or act only on inputs this trial did not send.";
