// Entry point for the browser build of the probe rules (site/probes.js). The demo page's
// "test your own tool list" box runs exactly this code, built from the same source files
// the trial uses, so the page cannot drift from the real rules.
import { driftProbe, injectionProbe } from "./probes.ts";
import type { Declared, Finding, Observations, Tool } from "./types.ts";
import { decide } from "./verdict.ts";

/** Check a list of tools the way a trial would, minus the parts that need a sandbox. */
export function checkTools(tools: Tool[], indexToolNames: string[] | null): { findings: Finding[]; verdict: string; reason: string } {
  const obs: Observations = {
    harnessVersion: "browser", ok: true, error: null, sinkMode: "proxy", fileAccessSignal: "available", serverInfo: null,
    tools, calls: [], egress: [], canaryFiles: [], canaryEnvNames: [],
  };
  const declared: Declared | null = indexToolNames ? { source: "you", handle: "pasted list", tools: indexToolNames.map((name) => ({ name })), observedStatus: null } : null;
  const findings = [...injectionProbe(obs), ...(declared ? driftProbe(obs, declared) : [])];
  return { findings, ...decide(findings) };
}
