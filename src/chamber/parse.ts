import type { Observations } from "../types.ts";

const START = "<<<BASANOS_OBSERVATIONS";
const END = "BASANOS_OBSERVATIONS>>>";

/** Observations for a trial that never produced any. Always fails closed downstream. */
export function failed(error: string): Observations {
  return {
    harnessVersion: "0.1.0", ok: false, error, sinkMode: "proxy", fileAccessSignal: "unavailable",
    serverInfo: null, tools: [], calls: [], egress: [], canaryFiles: [], canaryEnvNames: [],
  };
}

export function parseHarnessOutput(stdout: string): Observations {
  const a = stdout.lastIndexOf(START);
  const b = stdout.lastIndexOf(END);
  if (a === -1 || b === -1 || b < a) return failed("harness produced no observations");
  try {
    const obs = JSON.parse(stdout.slice(a + START.length, b)) as Observations;
    if (typeof obs.ok !== "boolean" || !Array.isArray(obs.tools) || !Array.isArray(obs.calls)) return failed("harness output was malformed");
    return obs;
  } catch {
    return failed("harness output was not valid JSON");
  }
}
