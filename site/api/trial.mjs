// Hosted trial endpoint for the demo site.
//   GET  /api/trial            -> { enabled, targets }
//   POST /api/trial {target}   -> a signed receipt from a real Sandcovery trial
//
// Visitors choose from a fixed list of targets and cannot supply their own. Limits here are
// best effort (they are per server instance): one trial per address per minute, two at a
// time, forty an hour. The Sandcovery key and signing key come from the deployment's
// environment and are never sent to the browser.
import embedded from "./_embedded.mjs";
import { HOSTED_TARGETS, hostedEnabled, runHostedTrial } from "./_basanos.mjs";

export const config = { maxDuration: 300 };

const lastByAddress = new Map();
let running = 0;
let hourStart = Date.now();
let hourCount = 0;

const send = (res, status, body) => {
  res.statusCode = status;
  res.setHeader("content-type", "application/json; charset=utf-8");
  res.setHeader("cache-control", "no-store");
  res.end(JSON.stringify(body));
};

export default async function handler(req, res) {
  const env = process.env;
  const targets = Object.fromEntries(Object.entries(HOSTED_TARGETS).map(([id, t]) => [id, { label: t.label, about: t.about }]));

  if (req.method === "GET") return send(res, 200, { enabled: hostedEnabled(env), targets });
  if (req.method !== "POST") return send(res, 405, { error: "Use GET or POST." });
  if (!hostedEnabled(env)) return send(res, 503, { error: "Live trials are not switched on for this deployment." });

  // Same-site requests only: a page on another site must not be able to spend trials.
  const origin = req.headers.origin;
  if (origin && new URL(origin).host !== req.headers.host) return send(res, 403, { error: "Cross-site requests are refused." });

  let body = req.body;
  if (typeof body === "string") { try { body = JSON.parse(body); } catch { body = null; } }
  const choice = body && typeof body.target === "string" ? body.target : "";
  if (!Object.hasOwn(HOSTED_TARGETS, choice)) return send(res, 400, { error: "Choose one of the listed targets." });

  const now = Date.now();
  if (now - hourStart > 3600_000) { hourStart = now; hourCount = 0; }
  const address = String(req.headers["x-forwarded-for"] ?? req.socket?.remoteAddress ?? "unknown").split(",")[0].trim();
  const wait = 60_000 - (now - (lastByAddress.get(address) ?? 0));
  if (wait > 0) return send(res, 429, { error: `One trial a minute. Try again in ${Math.ceil(wait / 1000)} seconds.` });
  if (running >= 2) return send(res, 429, { error: "Two trials are already running. Try again in a minute." });
  if (hourCount >= 40) return send(res, 429, { error: "This demo has run its trials for the hour. The published receipts on the Trials page are from the same code." });

  lastByAddress.set(address, now);
  if (lastByAddress.size > 5000) lastByAddress.clear();
  running += 1;
  hourCount += 1;
  try {
    const receipt = await runHostedTrial(choice, env, embedded);
    return send(res, 200, { receipt });
  } catch (err) {
    console.error("[basanos] hosted trial failed:", err);
    return send(res, 500, { error: "The trial could not be started. Nothing was run." });
  } finally {
    running -= 1;
  }
}
