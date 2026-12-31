# AntiArtex design

> **Superseded in part (2026-12-31).** This is the pre-measurement design. The
> stealth-recall rule here (promote a FLAG-band score, corroborated by agent
> shape) did not survive measurement: the agent-shape / referer / asset signals
> fire on real humans and were dropped; the real rule promotes a WATCH-band
> score on an exploit-tier probe or 4+ distinct missing pages. There is no
> systemd unit (the monitor runs in the foreground). See
> `docs/results-v4-antiartex.md` for what shipped.

2026-12-31. Rename of ArcNetShield plus a product skin: improve stealth
recall, harden against ARTEX-style recon/scanning, ship a one-command nginx
installer and a live monitor with a selectable protection mode.

## Intent

Turn the ArcNetShield batch judge into **AntiArtex**: an operator installs it
in one command on an nginx host, runs `antiartex monitor` against the access
log, and gets live yes/unsure/no verdicts — optionally blocking. The detector
is retuned to catch the stealthy, agent-shaped scanning (ARTEX-style) it
currently parks in `unsure`.

## Honest scope — what "protect from ARTEX" can and cannot mean

AntiArtex reads an nginx **access log**. Access logs do not record request
bodies or most headers. An ARTEX-style agent that carries its exploit payloads
in POST bodies and does little 404-generating recon is invisible to any
log-based detector. This is a hard ceiling, not a tuning knob.

So the deliverable is **"hardened against ARTEX-style recon and scanning,"**
never "full protection." Docs and CLI say exactly that.

## Goals

- Raise stealth recall without reopening the human false positives P2 closed.
- Wire the existing ARTEX-shape heuristic (`reads_like_agent`) into the live
  decision, as corroboration.
- One-command install + nginx configure.
- `antiartex monitor` tails the log live, with mode `alert` (default),
  `block-confirmed`, or `block-all` — the operator chooses.

## Non-goals / anti-goals

- No claim of full protection (see ceiling above).
- No pointing the installer at a live production nginx in this work; it is
  built and tested safely (dry-run / lab), the operator runs it for real.
- No Laya training (still on hold).
- No auto-block default: blocking is opt-in per the shared-IP false-block risk.

## Approaches considered

1. **Lower the core engine thresholds.** Rejected: raises human false positives
   globally; the whole point of P2 was to stop the core engine over-flagging humans.
2. **Corroborate the core engine flag with more bot-only signals** (chosen). Add
   ARTEX-shape, single-probe, and zero-asset corroboration beside the existing
   4+ distinct-404 one. A flag promotes to `yes` on *any* corroborator. Humans
   send referers, fetch assets and don't probe, so they stay `unsure`/`no`.
3. **Train a new model on ARTEX data.** Rejected for now: no real ARTEX run
   (gated), Laya on hold; would overfit to synthetic shape.

## Stealth-recall change (detector)

`detect()` verdict for a client with the core engine score `s`, distinct missing pages
`m`, probe count `p`, agent-shape `A`:

- `yes` if a standalone rule hit (p>=2 or m>=8), **or** `s>=FLAG` and any of
  (`m>=4`, `A`, `p>=1`).
- `unsure` if `s>=WATCH`, or too few requests.
- `no` otherwise.

`A` (`looks_like_agent(reqs)`) is `reads_like_agent` refactored to take a
client's request list: API-doc burst with no assets; >=5 thinking pauses
(2-60s) with >=10 distinct paths and <10% referer; or >=3 no-referer link
follows. These are behaviours a browser-driven human does not produce.

## Live monitor (corroboration-to-promote)

`antiartex monitor LOG [--mode ...]` tails the log (`tail -F` semantics), parses
each line, keeps rolling per-client state, and re-evaluates on each new line. A
client rated `unsure` is **promoted to `yes`** when later evidence trips a
corroborator. On `yes`:

- `alert` (default): print/log the verdict.
- `block-confirmed`: also block when the reason is a rule hit (probe /
  missing_pages), never core-engine-only.
- `block-all`: block on any `yes`.

Blocking is a pluggable action (default: append the IP to a deny file the
installer wires into nginx, or invoke fail2ban if present). The monitor never
blocks on `unsure`/`no`.

## Install

`install.sh` (repo root) + `antiartex install`:
- check nginx present and find the access log,
- ensure the log uses a combined format AntiArtex can parse (print the
  `log_format` snippet; do not silently edit live config),
- install the package (uv/pipx),
- drop a systemd unit template and an nginx `deny`-include template,
- print the exact next steps the operator runs.

Default is a **dry run that prints what it would do**; `--apply` performs the
safe, reversible steps. It does not restart nginx or enable blocking on its own.

## Rename

`arcnetshield` -> `antiartex` package and every import, `pyproject` name,
`__init__`, docs, scripts, tests, CLI `prog`. The on-disk folder was renamed
`/home/prasad/ArcNetSheild` -> `/home/prasad/AntiArtex` in a separate step after
the package rename. ARTEX remains the third-party agent name used in prose.

## Tests / proof

- TDD for `looks_like_agent` and the new `detect()` branches: stealth-shape +
  flag -> yes; referer-rich asset-fetching human + flag -> unsure.
- TDD for the monitor: an `unsure` client promoted to `yes` on later evidence;
  mode gating of the block action; no block on unsure/no.
- `scripts/eval_combined.py` re-run (real patched the core engine) to show final-stealth
  recall rises from 26/60 while Zenodo-human and clumsy FP do not.
- Full fast suite green.
