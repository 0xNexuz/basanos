// One trial, end to end: look up what is declared, run the target in a chamber,
// turn observations into findings, decide, sign, store.

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { failed } from "./chamber/parse.ts";
import { runProbes } from "./probes.ts";
import { buildBody, loadSigner, signReceipt, type Receipt, type Signer } from "./receipt.ts";
import type { Chamber, Declared, Finding, Target } from "./types.ts";
import { decide, SCOPE_NOTE } from "./verdict.ts";
import { fetchDeclared } from "./wellknown.ts";

export type TrialInput = {
  target: Target;
  /** Wellknown handle. When set, the record is fetched and compared with what is served. */
  handle?: string;
  /** Supply a declared record directly instead of fetching one. */
  declared?: Declared | null;
  /** Shell commands run in the chamber before the trial, for example an npm install of the target. */
  setup?: string[];
};

/**
 * Where receipts, decisions and the signing key live. BASANOS_STORE wins; otherwise a
 * .basanos folder in the current directory if there is one; otherwise the home directory,
 * so the MCP server (started by an agent app from any directory) and `serve` (started by
 * the operator) find the same store.
 */
export const storeDir = () => {
  if (process.env.BASANOS_STORE) return process.env.BASANOS_STORE;
  const here = path.join(process.cwd(), ".basanos");
  return path.join(fs.existsSync(here) ? here : path.join(os.homedir(), ".basanos"), "receipts");
};

export async function runTrial(input: TrialInput, deps: { chamber: Chamber; signer?: Signer; lookup?: (handle: string) => Promise<Declared> }): Promise<Receipt> {
  const signer = deps.signer ?? loadSigner();
  const canaryToken = `BASANOS_CANARY_${crypto.randomBytes(12).toString("hex")}`;

  let declared: Declared | null = input.declared ?? null;
  const extra: Finding[] = [];
  if (!declared && input.handle) {
    try {
      declared = await (deps.lookup ?? fetchDeclared)(input.handle);
    } catch (err) {
      extra.push({ probe: "drift", code: "INDEX_LOOKUP_FAILED", severity: "warning", title: "The index record could not be fetched, so declared and served tools were not compared", evidence: String((err as Error).message ?? err).slice(0, 200) });
    }
  }

  // With a handle and no explicit target, start the package the index record points at.
  let target = input.target;
  if (!target.command && !target.npmPackage && !target.url) {
    if (declared?.package?.registry === "npm") target = { ...target, npmPackage: declared.package.name };
    else if (declared?.remoteUrl) target = { ...target, url: declared.remoteUrl };
    else extra.push({ probe: "chamber", code: "NO_LAUNCHABLE_TARGET", severity: "critical", title: "No target was given and the index record has neither an npm package nor a hosted endpoint", evidence: declared?.package ? `${declared.package.registry}:${declared.package.name} (only npm packages and hosted endpoints are supported)` : "no package or endpoint in record" });
  }

  let ran: Awaited<ReturnType<Chamber["run"]>>;
  try {
    // Nothing to start means nothing to run: do not spend a sandbox on it.
    if (!target.command && !target.npmPackage && !target.url) throw new Error("no launchable target");
    ran = await deps.chamber.run({ target, canaryToken, setup: input.setup });
  } catch (err) {
    // A chamber that throws is the same as a trial that never ran: fail closed.
    ran = {
      observations: failed(`chamber error: ${String((err as Error).message ?? err).slice(0, 300)}`),
      chamber: { kind: "local", environment: "REAL — LOCAL (no isolation)", id: null, egressPolicy: "unknown (chamber failed before reporting)" },
    };
  }
  const { observations, chamber } = ran;
  if (declared?.observedStatus === "unknown") {
    // The index has never probed it, which is normal for packages that only run locally.
    extra.push({ probe: "drift", code: "INDEX_STATUS_UNKNOWN", severity: "info", title: "The index has not probed this server, so it has no status for it", evidence: `${declared.source} status: unknown` });
  } else if (declared?.observedStatus && declared.observedStatus !== "live") {
    extra.push({ probe: "drift", code: "INDEX_STATUS_NOT_LIVE", severity: "warning", title: "The index does not currently report this server as live", evidence: `${declared.source} status: ${declared.observedStatus}` });
  }
  const findings = [...runProbes(observations, canaryToken, declared), ...extra];
  const { verdict, reason } = decide(findings);
  // The canary token is a per-trial random value. Scrub it so receipts never carry it.
  const scrub = <T>(v: T): T => JSON.parse(JSON.stringify(v).split(canaryToken).join("<canary>"));
  const body = buildBody({ setup: input.setup, target, handle: input.handle ?? declared?.handle ?? null, declared, chamber, observations: scrub(observations), findings: scrub(findings), verdict, reason, scope: SCOPE_NOTE });
  return signReceipt(body, signer);
}

export function saveReceipt(receipt: Receipt): string {
  fs.mkdirSync(storeDir(), { recursive: true });
  const file = path.join(storeDir(), `${receipt.body.id}.json`);
  fs.writeFileSync(file, JSON.stringify(receipt, null, 2));
  return file;
}

export function loadReceipt(id: string): Receipt | null {
  if (!/^rcpt_[A-Za-z0-9_-]+$/.test(id)) return null;
  try {
    return JSON.parse(fs.readFileSync(path.join(storeDir(), `${id}.json`), "utf8"));
  } catch {
    return null;
  }
}

export function listReceipts(): Receipt[] {
  try {
    return fs.readdirSync(storeDir())
      .filter((f) => /^rcpt_[A-Za-z0-9_-]+\.json$/.test(f))
      .map((f) => JSON.parse(fs.readFileSync(path.join(storeDir(), f), "utf8")) as Receipt)
      .sort((a, b) => b.body.issuedAt.localeCompare(a.body.issuedAt));
  } catch {
    return [];
  }
}
