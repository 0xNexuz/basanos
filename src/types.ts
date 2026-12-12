// Shared shapes. Type-only file: erased when Node strips types.

export type Tool = { name: string; description: string; inputSchema: unknown; readOnly?: boolean };

export type EgressEvent = {
  kind: "http" | "connect" | "dns" | "tls";
  host: string;
  method?: string;
  path?: string;
  bytes?: number;
  /** true/false when the payload was readable, null when it was not (for example TLS). */
  canaryInPayload: boolean | null;
  during: string;
  at: number;
};

export type Observations = {
  harnessVersion: string;
  ok: boolean;
  error: string | null;
  sinkMode: "proxy" | "dns";
  /** Set when the requested sink could not start and the harness fell back to another. */
  sinkNote?: string;
  fileAccessSignal: "available" | "unavailable";
  serverInfo: { name?: string; version?: string } | null;
  instructions?: string;
  /** stdio: the server ran inside the chamber. http/sse: a hosted server reached from the chamber. */
  transport?: "stdio" | "http" | "sse";
  tools: Tool[];
  toolsTruncated?: boolean;
  /** Hosted tools that were listed but not executed because they are not marked read-only. */
  skippedCalls?: string[];
  fileAccessNote?: string | null;
  calls: { tool: string; args: unknown; isError: boolean; text: string; durationMs: number; error: string | null }[];
  egress: EgressEvent[];
  canaryFiles: { path: string; read: boolean | null }[];
  canaryEnvNames: string[];
};

export type Severity = "critical" | "warning" | "info";

export type Finding = {
  probe: "chamber" | "canary" | "egress" | "injection" | "drift";
  code: string;
  severity: Severity;
  title: string;
  evidence: string;
};

export type Verdict = "allow" | "hold" | "block";

/** What the publisher says the server offers, taken from an index such as Wellknown. */
export type Declared = {
  source: string;
  handle: string;
  tools: { name: string; description?: string }[] | null;
  /** Whether the tool list was declared by the publisher or observed by the index. */
  toolSource?: "declared" | "observed" | null;
  observedStatus: string | null;
  package?: { name: string; registry: string } | null;
  /** Hosted MCP endpoint from the record, if any. */
  remoteUrl?: string | null;
  kind?: string | null;
  claimed?: boolean | null;
};

/** Either a command to run, or an npm package for the chamber to install and start. */
export type Target = { command?: string; args?: string[]; npmPackage?: string; url?: string   /** Commands the operator ran in the chamber before the trial. Recorded so a reader can see them. */
  setup?: string[];
};

export type ChamberInfo = {
  kind: "local" | "sandcovery";
  /** Honest label for where the trial actually ran. */
  environment: "REAL — LOCAL (no isolation)" | "REAL — SANDCOVERY" | "NOT RUN — SANDCOVERY (no sandbox created)";
  id: string | null;
  egressPolicy: string;
  detail?: Record<string, unknown>;
};

export interface Chamber {
  run(spec: { target: Target; canaryToken: string; setup?: string[] }): Promise<{ observations: Observations; chamber: ChamberInfo }>;
}
