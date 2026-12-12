# Development notes

## The hosted demo

`site/` is a static site plus one function, `site/api/trial.mjs`, which runs a live trial for visitors. It is deliberately narrow: a visitor picks from a fixed list of targets and cannot name their own, so the endpoint cannot be used to run arbitrary code on the deployment's sandbox budget. It is rate limited (best effort, per server instance) and stays off unless the deployment has `SANDCOVERY_API_KEY` and `BASANOS_SIGNING_KEY` set.

The page's "test your own tool list" box runs `site/probes.js`, which is built from `src/probes.ts` and `src/verdict.ts`, so it is the same code a trial uses. After changing anything under `src/`, `harness/` or `fixtures/`, rebuild with `node scripts/build-hosted.mjs`; a test fails if the built files are stale.

## Layout

```
harness/run.mjs          runs inside the sandbox: canaries, sink, MCP client, raw observations
src/probes.ts            observations -> findings (pure functions)
src/verdict.ts           findings -> allow | hold | block
src/receipt.ts           canonical JSON, Ed25519 signing and verification
src/approval.ts          local approval page and signed decisions
src/wellknown.ts         Wellknown agent-record-v1 lookup
src/chamber/sandcovery.ts  sandbox lifecycle
src/chamber/local.ts     development chamber, no isolation
src/hosted.ts            fixed-target trial service behind the demo site
src/server.ts            MCP server (stdio)
src/cli.ts               command line
site/                    public demo page and published receipts
fixtures/                honest, hostile, hanging and hosted test servers
```

## History worth knowing

- The hosted Wellknown server was first blocked for quoting the attack phrases it detects. A phrase inside quotation marks is now held for a person instead, because quoting is both an honest way to describe an attack and a cheap way to disguise one.
- The one published approval was made before decisions had their own key and before the form recorded a name, so it carries neither. The site labels it as older signing.
