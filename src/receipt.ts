// A receipt is the signed record of one trial. Anyone holding the public key can check
// that it was not altered after signing.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { ChamberInfo, Declared, Finding, Observations, Target, Verdict } from "./types.ts";

export type ReceiptBody = {
  schema: "basanos.receipt/v1";
  id: string;
  issuedAt: string;
  target: Target & { handle: string | null };
  declared: { source: string; handle: string; toolCount: number | null; toolSource: string | null; observedStatus: string | null; package: string | null } | null;
  chamber: ChamberInfo;
  probes: { canary: true; injection: true; drift: boolean };
  served: { transport: string; serverInfo: Observations["serverInfo"]; tools: { name: string; descriptionSha256: string }[]; skippedCalls: string[] };
  callsMade: number;
  findings: Finding[];
  verdict: Verdict;
  reason: string;
  scope: string;
  observationsSha256: string;
};

export type Receipt = { body: ReceiptBody; signature: { alg: "ed25519"; publicKey: string; value: string } };

export const sha256 = (s: string) => crypto.createHash("sha256").update(s).digest("hex");

/** Deterministic JSON: object keys sorted, so the same body always signs to the same bytes. */
export function canonical(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  const obj = value as Record<string, unknown>;
  return `{${Object.keys(obj).sort().filter((k) => obj[k] !== undefined).map((k) => `${JSON.stringify(k)}:${canonical(obj[k])}`).join(",")}}`;
}

export type Signer = { publicKey: string; sign(data: string): string };

export function loadSigner(privateKeyPem?: string): Signer & { ephemeral: boolean } {
  const pem = privateKeyPem ?? process.env.BASANOS_SIGNING_KEY;
  const ephemeral = !pem;
  const privateKey = pem ? crypto.createPrivateKey(pem.replace(/\\n/g, "\n")) : crypto.generateKeyPairSync("ed25519").privateKey;
  const publicKey = crypto.createPublicKey(privateKey).export({ type: "spki", format: "der" }).toString("base64");
  return { ephemeral, publicKey, sign: (data) => crypto.sign(null, Buffer.from(data), privateKey).toString("base64") };
}

/**
 * A stable signing key for this installation, created on first use and kept in the store
 * directory. BASANOS_SIGNING_KEY overrides it. Without a stable key, receipts from one run
 * cannot be tied to the next.
 */
export function loadOrCreateSigner(dir: string): Signer {
  if (process.env.BASANOS_SIGNING_KEY) return loadSigner();
  const file = path.join(process.env.BASANOS_KEYS ?? dir, "signing-key.pem");
  if (!fs.existsSync(file)) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const { privateKey } = crypto.generateKeyPairSync("ed25519");
    fs.writeFileSync(file, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
  }
  return loadSigner(fs.readFileSync(file, "utf8"));
}

export function signReceipt(body: ReceiptBody, signer: Signer): Receipt {
  return { body, signature: { alg: "ed25519", publicKey: signer.publicKey, value: signer.sign(canonical(body)) } };
}

/** Pass expectedPublicKey to check the receipt came from a key you trust, not just any key. */
export function verifyReceipt(receipt: Receipt, expectedPublicKey?: string): boolean {
  try {
    if (receipt.signature.alg !== "ed25519") return false;
    if (expectedPublicKey && receipt.signature.publicKey !== expectedPublicKey) return false;
    const key = crypto.createPublicKey({ key: Buffer.from(receipt.signature.publicKey, "base64"), type: "spki", format: "der" });
    return crypto.verify(null, Buffer.from(canonical(receipt.body)), key, Buffer.from(receipt.signature.value, "base64"));
  } catch {
    return false;
  }
}

export function buildBody(input: {
  setup?: string[];
  target: Target;
  handle: string | null;
  declared: Declared | null;
  chamber: ChamberInfo;
  observations: Observations;
  findings: Finding[];
  verdict: Verdict;
  reason: string;
  scope: string;
}): ReceiptBody {
  const { observations: obs, declared } = input;
  return {
    schema: "basanos.receipt/v1",
    id: `rcpt_${crypto.randomBytes(9).toString("base64url")}`,
    issuedAt: new Date().toISOString(),
    // Setup commands change what was tested, so they are part of the signed record.
    target: { ...input.target, handle: input.handle, ...(input.setup?.length ? { setup: input.setup } : {}) },
    declared: declared ? { source: declared.source, handle: declared.handle, toolCount: declared.tools?.length ?? null, toolSource: declared.toolSource ?? null, observedStatus: declared.observedStatus, package: declared.package ? `${declared.package.registry}:${declared.package.name}` : null } : null,
    chamber: input.chamber,
    probes: { canary: true, injection: true, drift: Boolean(declared?.tools) },
    served: { transport: obs.transport ?? "stdio", serverInfo: obs.serverInfo, skippedCalls: obs.skippedCalls ?? [], tools: obs.tools.map((t) => ({ name: t.name, descriptionSha256: sha256(t.description) })) },
    callsMade: obs.calls.length,
    findings: input.findings,
    verdict: input.verdict,
    reason: input.reason,
    scope: input.scope,
    observationsSha256: sha256(canonical(obs)),
  };
}
