// Wellknown lookup: what does the publisher declare, and what has Wellknown observed?
//
// STATUS: UNVERIFIED response shape. The endpoint path comes from wellknown.network's
// own examples; the field names below are read defensively because the full schema has
// not been confirmed against a live response yet.

import type { Declared } from "./types.ts";

const BASE = process.env.WELLKNOWN_API_URL ?? "https://wellknown.network/api/v1";

function findTools(node: unknown, depth = 0): { name: string; description?: string }[] | null {
  if (!node || typeof node !== "object" || depth > 4) return null;
  const obj = node as Record<string, unknown>;
  const direct = obj.tools;
  if (Array.isArray(direct) && direct.length) {
    const tools = direct
      .map((t) => (typeof t === "string" ? { name: t } : t && typeof t === "object" && typeof (t as any).name === "string" ? { name: (t as any).name, description: (t as any).description } : null))
      .filter(Boolean) as { name: string; description?: string }[];
    if (tools.length) return tools;
  }
  for (const key of ["declared", "manifest", "derived", "observed", "agent", "record", "data"]) {
    const found = findTools(obj[key], depth + 1);
    if (found) return found;
  }
  return null;
}

export function toDeclared(handle: string, record: unknown): Declared {
  const obj = (record ?? {}) as Record<string, any>;
  const observed = obj.observed ?? obj.data?.observed ?? obj.agent?.observed ?? null;
  return {
    source: "wellknown",
    handle,
    tools: findTools(record),
    observedStatus: typeof observed?.status === "string" ? observed.status : null,
    raw: record,
  };
}

export async function fetchDeclared(handle: string, fetchImpl: typeof fetch = fetch): Promise<Declared> {
  const res = await fetchImpl(`${BASE}/agents/${encodeURIComponent(handle)}`, {
    headers: { accept: "application/json", ...(process.env.WELLKNOWN_API_KEY ? { authorization: `Bearer ${process.env.WELLKNOWN_API_KEY}` } : {}) },
    signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) throw new Error(`Wellknown returned ${res.status} for ${handle}`);
  return toDeclared(handle, await res.json());
}
