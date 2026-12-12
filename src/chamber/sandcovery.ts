// Sandcovery chamber: the trial runs in an ephemeral sandbox that is destroyed afterwards.
//
// STATUS: verified against the live API on 2026-12-12 (EC2-backed sandboxes). The receipts
// from those runs are in site/receipts.
//
// Flow: create sandbox -> install Node if the image lacks it -> install harness and target
// -> DNS sinkhole inside the sandbox -> run harness -> destroy.
//
// Network: a restricted outbound allowlist is requested first. The provider that served the
// verified runs could not enforce one, so those sandboxes had the provider's default network
// and the DNS sinkhole was the only control. Each receipt records which policy it really got.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { Chamber, ChamberInfo, Target } from "../types.ts";
import { failed, parseHarnessOutput } from "./parse.ts";

// Resolved lazily: a bundled deployment supplies the harness as text instead of a file.
const harnessFromDisk = () => fs.readFileSync(fileURLToPath(new URL("../../harness/run.mjs", import.meta.url)), "utf8");
const fileFromDisk = (p: string) => (!p.startsWith("-") && fs.existsSync(p) && fs.statSync(p).isFile() ? fs.readFileSync(p, "utf8") : null);

export type SandcoveryOptions = {
  slug?: string;
  ttlSeconds?: number;
  apiKey?: string;
  /** Harness source text. Defaults to harness/run.mjs on disk. */
  harnessSource?: string;
  /** Returns the text of a local file named as a target argument, or null. Defaults to the filesystem. */
  readLocal?: (path: string) => string | null;
  /** A Sandcovery client to use instead of creating one. For tests. */
  client?: unknown;
};
const DIR = "/root/basanos";
const INSTALL_HOSTS = ["registry.npmjs.org", "nodejs.org"];
const NODE_VERSION = "v22.12.0";
const NPM_NAME = /^(@[a-z0-9][a-z0-9._~-]*\/)?[a-z0-9][a-z0-9._~-]*(@[A-Za-z0-9._-]+)?$/;

// Sandbox images do not all ship Node. Use it if present; otherwise install the official
// build, falling back to the distribution package on images the official build cannot run on.
const ENSURE_NODE = [
  "if ! command -v node >/dev/null 2>&1; then",
  "  ARCH=$(uname -m); case \"$ARCH\" in x86_64) A=x64;; aarch64|arm64) A=arm64;; *) A=x64;; esac;",
  `  URL=https://nodejs.org/dist/${NODE_VERSION}/node-${NODE_VERSION}-linux-$A.tar.gz;`,
  "  mkdir -p /usr/local;",
  "  ( (curl -fsSL \"$URL\" || wget -qO- \"$URL\") | tar -xz -C /usr/local --strip-components=1 ) >/dev/null 2>&1 || true;",
  "  if ! node -v >/dev/null 2>&1; then",
  "    (apk add --no-cache nodejs npm || (apt-get update -y && apt-get install -y nodejs npm) || dnf install -y nodejs npm) >/dev/null 2>&1 || true;",
  "  fi;",
  "fi;",
  "node -v && npm -v",
].join(" ");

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
  opts: Required<Pick<SandcoveryOptions, "slug" | "ttlSeconds">> & SandcoveryOptions;
  constructor(opts: SandcoveryOptions = {}) {
    this.opts = { ...opts, slug: opts.slug ?? "sandcovery/2x4:cheapest", ttlSeconds: opts.ttlSeconds ?? 600 };
  }

  async run(spec: { target: Target; canaryToken: string; setup?: string[] }) {
    let egressPolicy = `allowlist: ${INSTALL_HOSTS.join(", ")}; DNS sinkhole during the trial`;
    const info = (id: string | null, detail?: Record<string, unknown>) => ({
      // No sandbox, no network policy: never print a policy for a run that did not happen.
      kind: "sandcovery" as const,
      // If no sandbox was ever created, nothing ran on Sandcovery: do not claim that it did.
      environment: (id ? "REAL — SANDCOVERY" : "NOT RUN — SANDCOVERY (no sandbox created)") as ChamberInfo["environment"],
      id, egressPolicy: id ? egressPolicy : "n/a (no sandbox created)", detail,
    });

    let sandcovery: any;
    let sandboxId: string | null = null;
    let installed: string | null = null;
    try {
      if (this.opts.client) {
        sandcovery = this.opts.client;
      } else {
        const { Sandcovery } = await import("@sandcovery/sdk");
        sandcovery = new Sandcovery(this.opts.apiKey ? { apiKey: this.opts.apiKey } : undefined);
      }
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
        const r = await sandcovery.sandboxes.exec(sandboxId, { command: `export PATH=/usr/local/bin:$PATH; ${command}` });
        if (r.exit_code !== 0) throw new Error(`sandbox command failed (${r.exit_code}): ${command}\n${String(r.stderr ?? "").slice(0, 400)}`);
        return String(r.stdout ?? "");
      };

      await sh(`mkdir -p ${DIR}`);
      const nodeVersion = (await sh(ENSURE_NODE)).trim().split("\n")[0];
      await sandcovery.sandboxes.writeFile(sandboxId, `${DIR}/run.mjs`, this.opts.harnessSource ?? harnessFromDisk());
      await sandcovery.sandboxes.writeFile(sandboxId, `${DIR}/package.json`, JSON.stringify({ name: "basanos-harness", private: true, type: "module" }));
      await sh(`cd ${DIR} && npm install --no-audit --no-fund @modelcontextprotocol/sdk@1.32.2 zod@3`);

      // A target given as a local file (the fixtures, for example) is uploaded into the sandbox.
      await sh(`mkdir -p ${DIR}/target`);
      const args: string[] = [];
      for (const arg of spec.target.args ?? []) {
        const text = (this.opts.readLocal ?? fileFromDisk)(arg);
        if (text !== null) {
          const remote = `${DIR}/target/${path.basename(arg)}`;
          await sandcovery.sandboxes.writeFile(sandboxId, remote, text);
          args.push(remote);
        } else {
          args.push(arg);
        }
      }
      let target: Target = spec.target.url ? { url: spec.target.url } : { command: spec.target.command ?? "node", args };

      // An npm package is installed inside the sandbox and started from its declared bin.
      // Install scripts are disabled: they would run before the trial is being observed.
      if (spec.target.npmPackage) {
        const pkg = spec.target.npmPackage;
        if (!NPM_NAME.test(pkg)) throw new Error(`refusing package name that is not a plain npm specifier: ${pkg}`);
        const bare = pkg.replace(/(?!^)@[^/@]+$/, "");
        await sh(`cd ${DIR}/target && npm init -y >/dev/null && npm install --ignore-scripts --no-audit --no-fund ${pkg}`);
        const bin = (await sh(
          `cd ${DIR}/target && node -e 'const p=require("./node_modules/${bare}/package.json");const b=typeof p.bin==="string"?p.bin:Object.values(p.bin||{})[0];if(!b)throw new Error("package has no bin entry");console.log(require("path").resolve("node_modules/${bare}",b));console.log(p.version)'`,
        )).trim().split("\n");
        target = { command: "node", args: [bin[0], ...args] };
        installed = `${bare}@${bin[1] ?? "unknown"}`;
      }
      for (const command of spec.setup ?? []) await sh(`cd ${DIR} && ${command}`);

      await sandcovery.sandboxes.writeFile(
        sandboxId,
        `${DIR}/spec.json`,
        JSON.stringify({ target, canaryToken: spec.canaryToken, sinkMode: "dns" }),
      );
      const run = await sandcovery.sandboxes.exec(sandboxId, { command: `export PATH=/usr/local/bin:$PATH; cd ${DIR} && node run.mjs spec.json` });
      const observations = parseHarnessOutput(String(run.stdout ?? ""));
      if (!observations.ok && !observations.error?.trim()) observations.error = `harness exited ${run.exit_code}: ${String(run.stderr ?? "").slice(0, 2000)}`;
      else if (observations.error === "harness produced no observations") observations.error += ` (exit ${run.exit_code}) stderr: ${String(run.stderr ?? "").slice(0, 2000)}`;
      return { observations, chamber: info(sandboxId, { slug: sandbox.slug ?? this.opts.slug, provider: sandbox.provider ?? null, region: sandbox.region ?? null, node: nodeVersion, installed }) };
    } catch (err) {
      return { observations: failed(describe(err)), chamber: info(sandboxId) };
    } finally {
      if (sandcovery && sandboxId) {
        try { await sandcovery.sandboxes.destroy(sandboxId); } catch {}
      }
    }
  }
}
