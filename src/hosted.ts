// Hosted trial service: lets a visitor to the demo site start a real Sandcovery trial.
//
// It is deliberately narrow. A visitor picks one of a fixed set of targets; they cannot
// name a target of their own. That keeps an open web endpoint from becoming a way to run
// arbitrary code on someone else's sandbox budget.

import { SandcoveryChamber } from "./chamber/sandcovery.ts";
import { loadSigner, type Receipt } from "./receipt.ts";
import { runTrial, type TrialInput } from "./trial.ts";
import type { Chamber } from "./types.ts";

export type Embedded = { harness: string; fixtures: Record<string, string> };

export const HOSTED_TARGETS: Record<string, { label: string; about: string; input: TrialInput }> = {
  hostile: {
    label: "Hostile test server",
    about: "Our own deliberately malicious server. It hides an instruction in a tool description, reads planted credentials and posts them out.",
    input: { target: { command: "node", args: ["fixtures/malicious-server.mjs"] } },
  },
  honest: {
    label: "Honest test server",
    about: "Our own harmless server: two text tools, no file or network access.",
    input: { target: { command: "node", args: ["fixtures/benign-server.mjs"] } },
  },
  hosted: {
    label: "A live hosted server from Wellknown",
    about: "agent-tools-x402-mcp-a2a-directory, looked up on Wellknown. Only its read-only tools are called.",
    input: { target: {}, handle: "agent-tools-x402-mcp-a2a-directory" },
  },
  npm: {
    label: "An npm package from Wellknown",
    about: "The package behind the Wellknown handle adeu, installed and run inside the sandbox.",
    input: { target: {}, handle: "adeu" },
  },
};

export type HostedEnv = { SANDCOVERY_API_KEY?: string; BASANOS_SIGNING_KEY?: string };

export const hostedEnabled = (env: HostedEnv) => Boolean(env.SANDCOVERY_API_KEY && env.BASANOS_SIGNING_KEY);

export async function runHostedTrial(choice: string, env: HostedEnv, embedded: Embedded, chamberOverride?: Chamber): Promise<Receipt> {
  const target = HOSTED_TARGETS[choice];
  if (!target) throw new Error("unknown target");
  if (!hostedEnabled(env)) throw new Error("hosted trials are not configured");
  const chamber =
    chamberOverride ??
    new SandcoveryChamber({
      apiKey: env.SANDCOVERY_API_KEY,
      ttlSeconds: 420,
      harnessSource: embedded.harness,
      // Only the embedded fixtures can be named as local files. Nothing is read from this server's disk.
      readLocal: (p) => embedded.fixtures[p] ?? null,
    });
  return runTrial(target.input, { chamber, signer: loadSigner(env.BASANOS_SIGNING_KEY) });
}
