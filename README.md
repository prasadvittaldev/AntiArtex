<p align="center">
  <img src="assets/logo.png" alt="AntiArtex" width="440">
</p>

# AntiArtex

A **log-based judge** that reads a client's recent HTTP requests from an nginx
access log and answers **`yes` / `no` / `unsure`** to the question *"is this an
automated scanner/agent?"* It pairs purpose-built probe/scanning rules with a
patched, vendored detection engine (`antiartex-core`), and is tuned to catch
**ARTEX-style reconnaissance and scanning**.

It can run as a one-off batch over an existing log (`antiartex detect`) or as a
live tail that judges clients as traffic arrives and, optionally, blocks them
(`antiartex monitor`).

---

## Demo

[![AntiArtex explainer — detection, banning, framework coverage, nginx install](recordings/antiartex-explainer.gif)](recordings/antiartex-explainer.mp4)

*Click the GIF for the full-quality MP4.* Every terminal segment is a real
asciinema capture of the actual `antiartex` CLI. Scenes: **detection**
(scanner / crawler → `yes`, real browser → `unsure`, never auto-banned) ·
**live ban** (block-confirmed mode writes the nginx deny file) ·
**framework coverage** (sqlmap · ffuf · Nikto · WPScan — it reads the log, not
the tool) · **one-command nginx install**. The scripts that build this video are
in [`recordings/build/`](recordings/build/).

---

## Honest scope — read this first

AntiArtex reads an nginx **access log**. An access log records the request line,
status, size, referer and user-agent — it does **not** carry request bodies or
most headers. Three consequences follow, and none of them are bugs:

- **Payload-in-POST agents are invisible.** An attacker that puts its exploit
  payloads in POST bodies and does little 404-generating recon cannot be seen by
  *any* access-log detector, AntiArtex included. This tool hardens you against
  **recon and scanning**, not against full exploitation.
- **Every field is attacker-controlled.** Path, user-agent and referer are text
  the client chooses, so they are treated as adversarial input, never trusted.
- **Blocking from a log has an unclosable risk.** See
  [Blocking and its risks](#blocking-and-its-risks) before you enable blocking.

Measured results, with the tradeoffs spelled out, are in
[`docs/results-v4-antiartex.md`](docs/results-v4-antiartex.md).

---

## How it works

```
nginx access log
      │  (one line per request)
      ▼
  logmodel         parse each line into a typed request
      │
      ▼
  detect           per client IP, combine two signals:
   ├─ our rules    distinct probe paths + distinct missing (404) pages,
   │               each counted within a rolling time window
   └─ antiartex-core  a patched, vendored LightGBM model (C daemon
                   `tinybotd`) that scores each client, re-keyed on IP
      │
      ▼
  verdict          yes / no / unsure  (+ a machine-readable reason)
```

**The core rule.** The core engine publishes two thresholds: `FLAG = 0.9579` (high
confidence) and `WATCH = 0.3754` (suspicious). The band between them is where
stealth scanners and confused humans overlap. AntiArtex promotes a **watch-band**
score to `yes` only when our rules corroborate it:

- score ≥ WATCH **and** ≥ 1 exploit-tier probe path → `yes` (reason `core+probe`)
- score ≥ WATCH **and** ≥ 4 distinct missing (404) pages → `yes` (reason `core+missing`)
- score ≥ WATCH but no corroboration → `unsure` (reason `core`)

The live monitor re-judges each client as new lines arrive, so a client that
starts `unsure` is **promoted to `yes`** once enough corroborating evidence
accumulates.

> **A measured warning baked into the design:** the "obvious" ARTEX-shape signals
> — an agent-like request order, a missing referer, a zero asset-fetch ratio —
> were tested and **fire on real humans, not attackers** in the watch band. They
> are *not* used. Only probe paths and 404 counts actually separate scanners from
> people. If you extend this tool, measure your signal against real human traffic
> before trusting it.

---

## Requirements

- **Linux** host with **nginx** (the installer reads `nginx -T`; detection works
  on any combined-format access log even without nginx installed).
- A **C toolchain** (`cc`/`make`) to build the vendored antiartex-core daemon.
- **Python ≥ 3.10**. [`uv`](https://docs.astral.sh/uv/) is recommended (it
  manages the interpreter and venv); plain `pip` also works.
- Read access to the nginx access log you want to watch.
- For **blocking**: root (or sudo) to edit nginx config once, and an `include`
  of a deny file inside the `http {}` block.

---

## Installation

### Quickest path (one command)

From a clone of this repo:

```bash
bash install.sh
```

This:

1. builds the detection daemon from the vendored `antiartex-core/` into
   `antiartex-core/build/` (gitignored),
2. installs the `antiartex` CLI (editable, via `uv` if present else `pip`),
3. exports `ANTIARTEX_CORE` to the build dir, and
4. runs `antiartex install` to check nginx, find your access log, and **print**
   the exact setup steps.

`install.sh` **never edits or reloads nginx** — step 4 only prints what to do.
Pass installer flags straight through, e.g.:

```bash
bash install.sh --access-log /var/log/nginx/mysite-access.log
bash install.sh --apply        # also create an empty deny-include file
```

### Manual install (for development)

```bash
# 1. Build the detection daemon from the vendored engine (one time, no network)
bash antiartex-core/build.sh

# 2. Point the CLI at the daemon (add to the monitor's environment, see below)
export ANTIARTEX_CORE="$PWD/antiartex-core/build"

# 3. Install the package
uv venv && uv pip install -e '.[dev]'     # or: python3 -m pip install -e '.[dev]'
```

> **Important for services:** the daemon's build output lives in the repo's
> `antiartex-core/build/` (gitignored), not in the wheel. If you install
> non-editable or run the monitor as a service, set `ANTIARTEX_CORE` in that
> process's environment to the `antiartex-core/build` directory, or detection
> falls back to rule-only and loses most of its stealth recall.

Verify:

```bash
antiartex --help
antiartex detect /var/log/nginx/access.log        # batch-judge an existing log
```

---

## Docker deployment

A ready-to-run stack (nginx + [Nginx UI](https://github.com/0xJacky/nginx-ui) +
the AntiArtex monitor, sharing one access log) lives in [`deploy/`](deploy/):

```bash
cd deploy
docker compose up --build        # demo site :8081, Nginx UI panel :8080
```

The monitor runs in `alert` mode against the shared log and prints a JSON
verdict per client. See [`deploy/README.md`](deploy/README.md) for ports, the
`realip` note, and how to point it at your own site. The engine is built inside
the image (no network needed); `ANTIARTEX_CORE` is set for you there.

---

## Configuring nginx

AntiArtex parses the **combined** log format. Make sure your access log uses it
(this is nginx's default `combined`; shown explicitly in case yours is custom):

```nginx
log_format combined '$remote_addr - $remote_user [$time_local] '
                    '"$request" $status $body_bytes_sent '
                    '"$http_referer" "$http_user_agent"';
access_log /var/log/nginx/access.log combined;
```

`antiartex install` auto-detects the active access-log path from `nginx -T`,
skipping `off`, `syslog:` sinks and `$variable` targets, and falls back to
`/var/log/nginx/access.log`.

### Behind a proxy / load balancer

If nginx sits behind a proxy, the real client IP is in `X-Forwarded-For`. Use
nginx's [`realip`](https://nginx.org/en/docs/http/ngx_http_realip_module.html)
module so `$remote_addr` becomes the true client — then AntiArtex judges and (if
enabled) blocks the right IP. Do **not** rely on `--xff` for blocking:
`X-Forwarded-For` is client-spoofable, so AntiArtex uses it for **identity only
and never blocks an XFF-derived IP**.

---

## Running the live monitor

```bash
antiartex monitor /var/log/nginx/access.log            # alert only (recommended)
```

It tails the log (handling log rotation and `copytruncate`), keeps a rolling
per-client buffer, and re-judges clients as evidence arrives.

### Modes

| Mode | What it does |
|------|--------------|
| `alert` *(default)* | Prints a verdict when a client is judged `yes`. Never blocks. Start here. |
| `block-confirmed` | Blocks only on a **standalone rule hit** (`probe` / `missing_pages`) — the high-precision signals. |
| `block-all` | Blocks on **any** `yes`, including watch-band core-engine promotions. Highest recall, highest false-positive risk. |

### Monitor flags

| Flag | Meaning |
|------|---------|
| `--mode {alert,block-confirmed,block-all}` | Protection mode (default `alert`). |
| `--block-file PATH` | nginx deny-include file to append blocked IPs to. Required to actually block. |
| `--allow IP` | Never block this IP. Repeatable. |
| `--xff` | Group clients by `X-Forwarded-For` (identity only; these are never blocked). |
| `--from-start` | Read the whole log first, not just new lines. |
| `--eval-every N` | Re-judge after every N new lines (default 20). |

### Enabling blocking

```bash
# 1. Create the deny-include file (safe, reversible)
antiartex install --apply --block-file /etc/nginx/antiartex-deny.conf

# 2. Include it in nginx (root, one time), then reload
#    add inside the http {} block:
#        include /etc/nginx/antiartex-deny.conf;
sudo nginx -t && sudo nginx -s reload

# 3. Run the monitor in a blocking mode
antiartex monitor /var/log/nginx/access.log \
    --mode block-confirmed --block-file /etc/nginx/antiartex-deny.conf
```

The monitor **appends** `deny <ip>;` lines to the deny file; it **never reloads
nginx itself** (that is your root-owned step/cron). It refuses to block when
`--xff` is set, and never blocks private, loopback, reserved or allowlisted IPs.

### Blocking and its risks

Because every judgement comes from an access log, a third-party page that
force-loads a probe URL — e.g. `<img src="https://your-site/.env">` embedded on
some *other* site — can make an ordinary visitor's browser emit scanner-shaped
requests and get that visitor's IP blocked. This is **inherent to log-based IP
blocking** and cannot be fully closed.

Guidance:

- **Prefer `alert`.** Treat blocking as opt-in and review the deny file.
- A `mistyped`-heavy human (someone hitting several wrong URLs) can look like
  directory-busting in a log. `block-confirmed` reduces but does not eliminate
  this.
- There is no auto-unblock. Prune the deny file and reload nginx to release IPs.

---

## Batch detection (no tailing)

Judge every client in an existing log and print the non-`no` verdicts as JSON:

```bash
antiartex detect /var/log/nginx/access.log          # yes/unsure clients
antiartex detect /var/log/nginx/access.log --all     # include clients judged no
antiartex detect /var/log/nginx/access.log --xff      # group on X-Forwarded-For
```

Each line is a JSON object: `client_ip`, `verdict`, `reason`, `requests_seen`,
`core_score`.

**Reasons you'll see:** `probe` / `missing_pages` (standalone rule hits),
`core+probe` / `core+missing` (watch-band score corroborated),
`core` (watch-band, uncorroborated → `unsure`), `too_few_requests`
(fewer than 5 requests → `unsure`), `nothing_found` (→ `no`).

---

## Configuration reference

| Knob | Where | Default | Meaning |
|------|-------|---------|---------|
| `ANTIARTEX_CORE` | env var | `antiartex-core/build` | Directory of the detection daemon + model files. Set this for non-editable / service installs. |
| `FLAG`, `WATCH` | `src/antiartex/engine.py` | `0.9579`, `0.3754` | the core engine's published high / suspicious thresholds. |
| `MIN_REQUESTS` | `src/antiartex/detect.py` | `5` | Fewer requests than this → `unsure` (`too_few_requests`). |
| `CORROBORATE_404` | `src/antiartex/detect.py` | `4` | Distinct missing pages that promote a watch-band score to `yes`. **Raise it** for higher precision against confused humans (trades away some stealth recall — see the sweep in the v4 results doc). |
| `CORROBORATE_PROBE` | `src/antiartex/detect.py` | `1` | Exploit-tier probes that promote a watch-band score. |
| `slow_window_s` | `TriggerConfig` in `src/antiartex/trigger.py` | `3600.0` | Rolling window (seconds) over which distinct probes / 404s are counted. |

---

## Development

```bash
uv venv && uv pip install -e '.[dev]'
uv run pytest -m 'not docker and not gpu'      # fast suite (no lab, no GPU)
uv run pytest tests/test_detect.py             # one module
```

> If you ever move or rename the project directory, rebuild the venv — uv bakes
> absolute paths into `.venv` scripts: `rm -rf .venv && uv sync --extra dev`.

Other entry points:

- `scripts/eval_combined.py` — evaluation harness over labelled runs.
- `lab/lab.sh up|down|reset|smoke` — a local nginx + DVWA attack lab
  (**internal network only; no published ports**) for generating traffic.
- `src/antiartex/serve.py` — an HTTP judging endpoint (library module; not a
  CLI subcommand).
- `antiartex-core/` — the vendored, frozen detection engine (a fork of Tellbit;
  attribution in [`NOTICE`](NOTICE)).

---

## Results and history

- [`docs/results-v4-antiartex.md`](docs/results-v4-antiartex.md) — **latest.**
  Stealth recall 43% → 70% on the `finalstealth` set, with real-human false
  positives unchanged at 0.02%. Note this is **tuning, not a blind holdout**: the
  thresholds and corroborators were chosen against that set, so 70% is a fitted
  number (the doc says so). Also covers the confused-human tradeoff and the
  `CORROBORATE_404` sweep.
- [`docs/results-v3-combined.md`](docs/results-v3-combined.md) — our rule + the core engine.
- [`docs/results-v2-core.md`](docs/results-v2-core.md) — core-engine comparison.
- [`docs/results-v1-baseline.md`](docs/results-v1-baseline.md) — the first
  baseline, which turned out to be a **missing-referer artefact** (kept as a
  cautionary record; don't quote its numbers).

## License

AntiArtex is licensed under the **Apache License, Version 2.0** — see
[`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).

The detection engine in [`antiartex-core/`](antiartex-core/) is a **fork of
[Tellbit](https://github.com/pimteam/tellbit)** (Apache-2.0 — both the C code
and the trained model weights), frozen at upstream commit `bd92a30d` (v1.1.0)
with one AntiArtex change (an identity-mode / rescore option). The product and
its code refer to it by AntiArtex's own names; the upstream attribution,
required by Apache-2.0, is recorded in [`NOTICE`](NOTICE), and the original
Apache-2.0 licence is kept at [`antiartex-core/LICENSE`](antiartex-core/LICENSE).

## Security notes

- Treat all log fields as adversarial input.
- `X-Forwarded-For` is spoofable: identity-only, never blocked. Use nginx
  `realip` behind a proxy.
- Blocking has a forced-browsing false-positive risk (above). Prefer `alert`.
- The core-engine model is vendored and patched locally; nothing is sent upstream.
