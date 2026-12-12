// Wellknown lookup: what has the index recorded about this server?
//
// Record shape confirmed against a live agent-record-v1 response on 2026-12-12:
//   toolSurface.toolNames   tool names Wellknown observed when it probed the server
//   observed.tools[].name   the same list, with descriptions
//   observed.status         live / degraded / down
//   package.{name,registry} where the server is published (npm, pypi)
//   declared.tools          usually null: publishers rarely declare tools themselves
// So the baseline Basanos compares against is mostly what Wellknown observed, and the
// drift probe answers: does the chamber see the same tools the index saw?

import type { Declared } from "./types.ts";

const BASE = process.env.WELLKNOWN_API_URL ?? "https://wellknown.network/api/v1";

type NamedTool = { name: string; description?: string };

function toolList(value: unknown): NamedTool[] | null {
  if (!Array.isArray(value) || !value.length) return null;
  const tools = value
    .map((t) => (typeof t === "string" ? { name: t } : t && typeof t === "object" && typeof (t as any).name === "string" ? { name: (t as any).name, description: (t as any).description } : null))
    .filter(Boolean) as NamedTool[];
  return tools.length ? tools : null;
}

export function toDeclared(handle: string, record: unknown): Declared {
  const r = (record ?? {}) as Record<string, any>;
  const candidates: [Declared["toolSource"], unknown][] = [
    ["declared", r.declared?.tools],
    ["observed", r.observed?.tools],
    ["observed", r.toolSurface?.toolNames],
    ["declared", r.tools],
  ];
  let tools: NamedTool[] | null = null;
  let toolSource: Declared["toolSource"] = null;
  for (const [source, value] of candidates) {
    const found = toolList(value);
    if (found) { tools = found; toolSource = source; break; }
  }
  let pkg = r.package && typeof r.package.name === "string" ? { name: r.package.name as string, registry: String(r.package.registry ?? "") } : null;
  const endpoints: any[] = Array.isArray(r.declared?.endpoints) ? r.declared.endpoints : [];
  if (!pkg) {
    // Packages also appear as endpoints, for example { type: "package_npm", url: "npm:@scope/name" }.
    for (const e of endpoints) {
      const m = /^package_([a-z0-9]+)$/.exec(String(e?.type ?? ""));
      const url = String(e?.url ?? "");
      if (m && url) { pkg = { registry: m[1], name: url.replace(new RegExp(`^${m[1]}:`), "") }; if (m[1] === "npm") break; }
    }
  }
  const remote = endpoints.find((e) => /^mcp_(streamable_http|sse|http)$/.test(String(e?.type ?? "")) && /^https:\/\//.test(String(e?.url ?? "")));
  return {
    source: "wellknown",
    handle: typeof r.handle === "string" ? r.handle : handle,
    tools,
    toolSource,
    observedStatus: typeof r.observed?.status === "string" ? r.observed.status : null,
    package: pkg,
    remoteUrl: remote ? String(remote.url) : null,
    kind: typeof r.kind === "string" ? r.kind : null,
    claimed: typeof r.verification?.claimed === "boolean" ? r.verification.claimed : null,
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
