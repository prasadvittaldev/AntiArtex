# ARTEX source audit (Task 14 gate)

**Date:** 2026-12-30
**Scope read (not run):** `BaaRai/ARTEX` @ `28b5b81d` and `BaaRai/Norma` @ `b0e770a`, cloned read-only.
**Reviewer note:** this is a focused safety + behaviour read, **not** a line-by-line audit of a 3,725-commit monorepo. Isolation (an offline VM), not this read, is the primary control.

## Why an audit at all

ARTEX's original repo was removed on 2026-10-08; Sophos reported a **backdoored Docker image** circulating. We therefore build **from source**, never from a published image, and read the source first.

## Findings

| Check | Result |
|---|---|
| Remote-exec on install (`curl \| sh`, `base64 -d`, `eval` of fetched content) | **None in runtime code.** Only `install.sh` runs `curl get.docker.com \| sh` — the standard Docker installer, which we skip (we build from source). The `eval` hits are an internal Go "hook VM" interpreter under `traffic/hookvm/`, not remote code. |
| Auto-updater | `update.sh` does `git pull --ff-only` behind an interactive y/n prompt; `server/update_check.go` only GETs the GitHub releases API for a version string. No silent fetch-and-run. We do not run `update.sh`. |
| Outbound hosts in `norma` + `egress`/`agent`/`enrich`/`notify` | All test/lab/CTF hosts, attack targets (incl. `169.254.169.254` cloud-metadata as a *target*), configured LLM providers (`api.anthropic.com`, `api.openai.com`, `api.fireworks.ai`, `openrouter.ai`, Volcengine `ark`), Slack/webhook notifiers, and Sentry telemetry (`o1.ingest.sentry.io`). No pastebin/unknown C2/exfil host. |
| Isolation facilities | The project ships `egress-guard/` (deny-by-default allowlist, selftest), `landlock/`, `hardening/`, and a real `ARTEX_SANDBOX=required` mode that runs each worker in its own container under an egress policy. |
| `norma` red-flag scan | Zero matches. |

**Telemetry note:** `o1.ingest.sentry.io` could receive crash telemetry. Neutralised by running offline (no egress) and by the scripted model stand-in (no outbound calls at all).

## Decision: **conditional GO**

Build from source and run **only** under all of:

1. **Offline VM.** A throwaway VM with networking disabled after provisioning (no internet, no host LAN). Never the published Docker image.
2. **Scripted model stand-in** for data generation — no real LLM, so no outbound calls. (A real/local model is a later, separate decision.)
3. `ARTEX_SANDBOX=required`, `egress-guard` allowlist empty (deny-all), traffic pointed only at the lab targets inside the VM.
4. Capture only the lab proxy's access log; hold back some ARTEX runs for the test split.

If VM provisioning is impractical here, the fallback (per the design) is to reshape Strix/PentAGI logs to ARTEX's documented behaviour and report those results separately as an approximation.

## Residual risk

The codebase is too large to have read in full; a well-hidden payload cannot be excluded by reading alone. The offline VM bounds the blast radius to that VM and the lab inside it. This is why actually *running* ARTEX remains the one step surfaced to the user before execution.
