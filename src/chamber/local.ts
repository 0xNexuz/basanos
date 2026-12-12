// Local chamber: runs the harness as a child process on this machine.
// There is NO isolation here. It exists for development and tests, and receipts say so.
// Never point it at a server you do not already trust.

import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { Chamber, Target } from "../types.ts";
import { failed, parseHarnessOutput } from "./parse.ts";

const HARNESS = fileURLToPath(new URL("../../harness/run.mjs", import.meta.url));

export class LocalChamber implements Chamber {
  timeoutMs: number;
  constructor(opts: { timeoutMs?: number } = {}) {
    this.timeoutMs = opts.timeoutMs ?? 120_000;
  }

  async run(spec: { target: Target; canaryToken: string }) {
    const chamber = { kind: "local" as const, environment: "REAL — LOCAL (no isolation)" as const, id: null, egressPolicy: "none (proxy sink only)" };
    if (spec.target.npmPackage || (!spec.target.command && !spec.target.url)) {
      // Installing an unknown package on the host is exactly what Basanos exists to prevent.
      return { observations: failed("the local chamber has no isolation and will not install a package; use the sandcovery chamber"), chamber };
    }
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "basanos-spec-"));
    const specFile = path.join(dir, "spec.json");
    fs.writeFileSync(specFile, JSON.stringify({ target: spec.target, canaryToken: spec.canaryToken, sinkMode: "proxy" }));
    try {
      const stdout = await new Promise<string>((resolve, reject) => {
        const child = spawn(process.execPath, [HARNESS, specFile], { stdio: ["ignore", "pipe", "ignore"] });
        let out = "";
        const timer = setTimeout(() => { child.kill("SIGKILL"); reject(new Error(`chamber timed out after ${this.timeoutMs}ms`)); }, this.timeoutMs);
        child.stdout.on("data", (d) => { out += d; });
        child.on("error", (e) => { clearTimeout(timer); reject(e); });
        child.on("close", (code, signal) => {
          clearTimeout(timer);
          if (signal) reject(new Error(`chamber was killed by ${signal}`));
          else resolve(out);
        });
      });
      return { observations: parseHarnessOutput(stdout), chamber };
    } catch (err) {
      return { observations: failed(String((err as Error).message ?? err)), chamber };
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
}
