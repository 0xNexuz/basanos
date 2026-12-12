// One trial, end to end: look up what is declared, run the target in a chamber,
// turn observations into findings, decide, sign, store.

import crypto from "node:crypto";
import fs from "node:fs";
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

const STORE = process.env.BASANOS_STORE ?? path.join(process.cwd(), ".basanos", "receipts");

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

  let ran: Awaited<ReturnType<Chamber["run"]>>;
  try {
    ran = await deps.chamber.run({ target: input.target, canaryToken, setup: input.setup });
  } catch (err) {
    // A chamber that throws is the same as a trial that never ran: fail closed.
    ran = {
      observations: failed(`chamber error: ${String((err as Error).message ?? err).slice(0, 300)}`),
      chamber: { kind: "local", environment: "REAL — LOCAL (no isolation)", id: null, egressPolicy: "unknown (chamber failed before reporting)" },
    };
  }
  const { observations, chamber } = ran;
  const findings = [...runProbes(observations, canaryToken, declared), ...extra];
  const { verdict, reason } = decide(findings);
  // The canary token is a per-trial random value. Scrub it so receipts never carry it.
  const scrub = <T>(v: T): T => JSON.parse(JSON.stringify(v).split(canaryToken).join("<canary>"));
  const body = buildBody({ target: input.target, handle: input.handle ?? declared?.handle ?? null, declared, chamber, observations: scrub(observations), findings: scrub(findings), verdict, reason, scope: SCOPE_NOTE });
  return signReceipt(body, signer);
}

export function saveReceipt(receipt: Receipt): string {
  fs.mkdirSync(STORE, { recursive: true });
  const file = path.join(STORE, `${receipt.body.id}.json`);
  fs.writeFileSync(file, JSON.stringify(receipt, null, 2));
  return file;
}

export function loadReceipt(id: string): Receipt | null {
  if (!/^rcpt_[A-Za-z0-9_-]+$/.test(id)) return null;
  try {
    return JSON.parse(fs.readFileSync(path.join(STORE, `${id}.json`), "utf8"));
  } catch {
    return null;
  }
}
