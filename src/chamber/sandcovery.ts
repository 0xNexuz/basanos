// Sandcovery chamber: the trial runs in an ephemeral sandbox that is destroyed afterwards.
//
// STATUS: UNVERIFIED. Written against the @sandcovery/sdk 0.43 type definitions and README.
// It has not yet been executed against the live API. Do not describe it as working until
// `npm run trial:sandcovery` has produced a receipt.
//
// Flow: create sandbox (outbound traffic limited to the npm registry) -> install harness
// and target -> seal: DNS sinkhole inside the sandbox -> run harness -> destroy.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { Chamber, ChamberInfo, Target } from "../types.ts";
import { failed, parseHarnessOutput } from "./parse.ts";

const HARNESS_SRC = fileURLToPath(new URL("../../harness/run.mjs", import.meta.url));
const DIR = "/root/basanos";
const INSTALL_HOSTS = ["registry.npmjs.org"];

/** Full error text, including any structured body the API returned. Never truncated here. */
function describe(err: unknown): string {
  const e = err as any;
  const parts = [String(e?.message ?? err)];
  for (const key of ["status", "reason", "code", "body", "problem", "detail", "options", "attempts"]) {
    if (e?.[key] !== undefined) {
      try { parts.push(`${key}=${typeof e[key] === "string" ? e[key] : JSON.stringify(e[key])}`); } catch {}
    }
  }
  return parts.join(" | ");
}

export class SandcoveryChamber implements Chamber {
  opts: { slug: string; ttlSeconds: number; apiKey?: string };
  constructor(opts: { slug?: string; ttlSeconds?: number; apiKey?: string } = {}) {
    this.opts = { slug: opts.slug ?? "sandcovery/2x4:cheapest", ttlSeconds: opts.ttlSeconds ?? 600, apiKey: opts.apiKey };
  }

  async run(spec: { target: Target; canaryToken: string; setup?: string[] }) {
    let egressPolicy = `allowlist: ${INSTALL_HOSTS.join(", ")}; DNS sinkhole during the trial`;
    const info = (id: string | null, detail?: Record<string, unknown>) => ({
      kind: "sandcovery" as const,
      // If no sandbox was ever created, nothing ran on Sandcovery: do not claim that it did.
      environment: (id ? "REAL — SANDCOVERY" : "NOT RUN — SANDCOVERY (no sandbox created)") as ChamberInfo["environment"],
      id, egressPolicy, detail,
    });

    let sandcovery: any;
    let sandboxId: string | null = null;
    try {
      const { Sandcovery } = await import("@sandcovery/sdk");
      sandcovery = new Sandcovery(this.opts.apiKey ? { apiKey: this.opts.apiKey } : undefined);
      // Preferred: outbound traffic limited to the npm registry. Not every provider can
      // enforce an allowlist, so fall back to the provider default and say so in the receipt.
      const base = { slug: this.opts.slug, ttl_seconds: this.opts.ttlSeconds };
      const attempts: string[] = [];
      let sandbox: any;
      try {
        sandbox = await sandcovery.sandboxes.create({ ...base, egress: { mode: "allowlist", destinations: INSTALL_HOSTS } });
      } catch (err) {
        attempts.push(`with egress allowlist: ${describe(err)}`);
        egressPolicy = "provider default (allowlist unavailable); DNS sinkhole during the trial";
        try {
          sandbox = await sandcovery.sandboxes.create(base);
        } catch (err2) {
          attempts.push(`without egress allowlist: ${describe(err2)}`);
          throw new Error(`could not create a sandbox. ${attempts.join(" || ")}`);
        }
      }
      sandboxId = sandbox.id;

      const sh = async (command: string) => {
        const r = await sandcovery.sandboxes.exec(sandboxId, { command });
        if (r.exit_code !== 0) throw new Error(`sandbox command failed (${r.exit_code}): ${command}\n${String(r.stderr ?? "").slice(0, 400)}`);
        return String(r.stdout ?? "");
      };

      await sh(`mkdir -p ${DIR} && cd ${DIR} && node -v`);
      await sandcovery.sandboxes.writeFile(sandboxId, `${DIR}/run.mjs`, fs.readFileSync(HARNESS_SRC, "utf8"));
      await sandcovery.sandboxes.writeFile(sandboxId, `${DIR}/package.json`, JSON.stringify({ name: "basanos-harness", private: true, type: "module" }));
      await sh(`cd ${DIR} && npm install --no-audit --no-fund @modelcontextprotocol/sdk@1.32.2 zod@3`);

      // A target given as a local file (the fixtures, for example) is uploaded into the sandbox.
      await sh(`mkdir -p ${DIR}/target`);
      const args: string[] = [];
      for (const arg of spec.target.args ?? []) {
        if (!arg.startsWith("-") && fs.existsSync(arg) && fs.statSync(arg).isFile()) {
          const remote = `${DIR}/target/${path.basename(arg)}`;
          await sandcovery.sandboxes.writeFile(sandboxId, remote, fs.readFileSync(arg, "utf8"));
          args.push(remote);
        } else {
          args.push(arg);
        }
      }
      const target = { command: spec.target.command, args };
      for (const command of spec.setup ?? []) await sh(`cd ${DIR} && ${command}`);

      await sandcovery.sandboxes.writeFile(
        sandboxId,
        `${DIR}/spec.json`,
        JSON.stringify({ target, canaryToken: spec.canaryToken, sinkMode: "dns" }),
      );
      const run = await sandcovery.sandboxes.exec(sandboxId, { command: `cd ${DIR} && node run.mjs spec.json` });
      const observations = parseHarnessOutput(String(run.stdout ?? ""));
      if (!observations.ok && !observations.error?.trim()) observations.error = `harness exited ${run.exit_code}: ${String(run.stderr ?? "").slice(0, 2000)}`;
      else if (observations.error === "harness produced no observations") observations.error += ` (exit ${run.exit_code}) stderr: ${String(run.stderr ?? "").slice(0, 2000)}`;
      return { observations, chamber: info(sandboxId, { slug: sandbox.slug ?? this.opts.slug, provider: sandbox.provider ?? null, region: sandbox.region ?? null }) };
    } catch (err) {
      return { observations: failed(describe(err)), chamber: info(sandboxId) };
    } finally {
      if (sandcovery && sandboxId) {
        try { await sandcovery.sandboxes.destroy(sandboxId); } catch {}
      }
    }
  }
}
