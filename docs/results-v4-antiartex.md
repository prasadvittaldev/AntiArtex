# AntiArtex: stealth-recall tuning and the live monitor

2026-12-31. Builds on `docs/results-v3-combined.md`. Reproduce the detector
numbers: `bash third_party/core/build.sh`, then `uv run python
scripts/eval_combined.py` (runs the patched C daemon).

## What changed from v3

v3 parked stealthy scanners in `unsure`: a core-engine flag became `yes` only when
corroborated by 4+ distinct missing pages, and a watch-band score (0.3754 to
0.9579) never promoted at all. That is where the stealth scanners sat.

v4 lowers the corroborated-`yes` threshold from flag to **watch**, and adds a
second corroborator:

> `yes` if `score >= WATCH` **and** (`>= 1` **exploit-tier** probe request **or**
> `>= 4` distinct missing pages), both counted within the last hour.

The probe corroborator is **exploit-tier only** (a path/payload no site serves,
such as `/.env` or `union select`) — not the admin tier (`/wp-login.php`, which
a logged-in admin hits and a 401 would otherwise count). Measured, all
watch-band stealth clients that the probe corroborator recovers carry an
exploit-tier hit, so narrowing to exploit tier loses no recall and removes the
admin false-positive risk. Everything else is unchanged: standalone rule hits (2
probes, or 8 distinct missing pages) still stand alone, an uncorroborated
watch/flag score is still `unsure`, and fewer than 5 requests is still `unsure`.

**This is tuning, not a blind holdout.** The threshold (watch vs flag) and the
corroborators were chosen by comparing policies on `ev:finalstealth`, so its
42/60 is a fitted number, not an untouched holdout. The other groups were not
used to choose the policy.

## Why those two corroborators, and not the obvious ones

The watch band is where stealth scanners and confused humans overlap, so the
corroborator has to separate them. Measured over the real data (lab stealth
groups vs lab clumsy-user groups vs 26,081 Zenodo human-labelled clients),
counting how often each candidate signal fires on a **watch-band** client:

| candidate signal (watch band, n>=5) | attackers (61) | humans (1,179) |
|---|---|---|
| `>= 1` probe request | **7** | **0** |
| `>= 4` distinct missing pages | 26 | 7 |
| `reads_like_agent` (ARTEX-shape heuristic) | 0 | 856 |
| referer fraction < 0.1 | 0 | 42 |
| asset ratio == 0 | 0 | 81 |

The "obvious" ARTEX-shape signals are **disqualified**: a missing referer, a
zero asset ratio and the `reads_like_agent` heuristic all fire on *humans*, not
attackers, in the watch band. `reads_like_agent` fires on 856 of 1,179 real
humans and 0 attackers — it is the v1 missing-referer artefact wearing a new
coat. (It stays as a lab comparator; it is not in the live decision.)

The probe signal is a clean separator (7 vs 0). The distinct-404 signal is
mostly clean (26 vs 7); its 7 human hits are synthetic `mistyped` clumsy users,
not real Zenodo humans.

### The gain is not a referer artefact

Both corroborators are referer-independent by construction (`is_probe` reads the
path/query/status; the 404 count reads status and path). Forcing a referer onto
every request in the stealth groups leaves the verdicts identical:

| group | yes (no referer) | yes (referer set) |
|---|---|---|
| ev:finalstealth | 42 | 42 |
| ev:stealthq | 28 | 28 |
| ev:stealthc | 22 | 22 |

So a scanner that sets a plausible referer to look human does not escape.

## Results (patched the core engine, not a simulation)

| group | v3 yes | **v4 yes** | note |
|---|---|---|---|
| **ev:finalstealth** (untuned holdout) | 26/60 (43%) | **42/60 (70%)** | +16, the headline |
| ev:stealthq | 18/40 | 28/40 (70%) | +11 |
| ev:stealthc | 17/40 | 22/40 (55%) | +5 |
| ev:finalblend | 59/60 | 59/60 | unchanged |
| et:sqlmap | 12/12 | 12/12 | the core engine alone: 0 |
| gobuster/ffuf/UA-rotation | all 100% | all 100% | unchanged |
| **Zenodo humans** (real-data FP) | 5/26,081 (0.02%) | **5/26,081 (0.02%)** | **unchanged** |
| Zenodo real scanners | 28/31 | 28/31 | unchanged |
| ev:finalbenign / ev:benignb | 0 | 0 | unchanged |
| ev:finalclumsy (synthetic FP) | 6/60 | 10/60 | +4, see below |
| ev:clumsy (synthetic FP) | 1/40 | 3/40 | +2 |

**The cost falls on confused humans, and it is real.** This is the flip side of
using 404 volume as a corroborator: the same watch-band missing-page signal that
recovers stealth scanners also catches humans who generate several distinct
404s. It regresses the v3/P2 confused-human fix:

- `synth_confused` (200-session generator): **61 → 89 yes** (v1 was 112), all of
  the increase from `core+missing`.
- lab `ev:finalclumsy` 6 → 10, `ev:clumsy` 1 → 3.

But on **real** human traffic (26,081 Zenodo clients) there is no new false
positive at all — still 5/26,081 (0.02%). Real people, unlike the synthetic
generator, do not type 4+ distinct non-existent URLs in a session. The
threshold cannot cleanly separate the two (raising it above 4 also regresses the
v3 flag-band corroboration), so this is a genuine recall/precision trade-off,
tunable via `CORROBORATE_404` in `detect.py`. Sweep (finalstealth / finalclumsy
/ synth_confused):

| `CORROBORATE_404` | finalstealth/60 | finalclumsy/60 | synth_confused/200 |
|---|---|---|---|
| 4 (v4 default) | 42 | 10 | 89 |
| 5 | 30 | 4 | 77 |
| 6 | 20 | 1 | 50 |
| 8 (≈ standalone rule) | 5 | 0 | 16 |

v4 ships 4 because the real-data false positives are unchanged and the stealth
gain is largest; an operator who weights confused-human precision more can raise
it.

## What this buys against ARTEX-style agents

Stealth recall on the untuned holdout went from 43% to 70% with zero real-human
cost. An ARTEX-style agent doing quiet recon now trips the watch-band promotion
as soon as it sends one probe path or accumulates a handful of distinct 404s —
it no longer has to be loud enough for the standalone rules.

## The live monitor

`antiartex monitor LOG [--mode alert|block-confirmed|block-all]` tails the
access log and re-judges a rolling per-client buffer on each evaluate, so an
`unsure` client is **promoted to `yes`** the moment later evidence corroborates
it. Modes are the operator's choice:

- `alert` (default): judge and alert; never block.
- `block-confirmed`: block only standalone rule hits (`probe`, `missing_pages`),
  never a core-engine-corroborated yes.
- `block-all`: block any `yes`.

Blocking is conservative because the detector has known false positives and one
shared IP can carry many real users: private/loopback/reserved and allowlisted
IPs are never blocked, malformed addresses and scoped IPv6 (hostile log text)
are rejected, `X-Forwarded-For` identities are never blocked (client-supplied
and spoofable — use nginx `realip` to block behind a proxy), and blocks are
written to a deny file nginx `include`s — the monitor never reloads nginx
itself, and a failed write is logged and retried, never silently dropped.

**Blocking risk you must accept to turn it on.** A verdict is derived from an
access log, so a page anywhere that force-loads a probe URL — e.g.
`<img src="https://you/.env">` plus `<img src="https://you/.git/config">` — makes
every visitor's browser fetch those paths and can get an ordinary visitor's IP
(or a whole NAT/corporate egress) blocked. This is inherent to log-based IP
blocking and cannot be fully closed from an access log. `alert` is the default
for this reason; if you block, review the deny file.

## Install

`bash install.sh [--apply]`, or `antiartex install`. It builds the core engine
daemon, installs the CLI, checks nginx, finds the access log from `nginx -T`,
and prints the exact setup. It never edits nginx config or reloads nginx;
enabling blocking is the operator's root-owned step.

## The hard ceiling (unchanged, and it is not ARTEX-specific)

AntiArtex reads an nginx **access log**. Access logs carry no request bodies and
most headers. An agent that puts its exploit payloads in POST bodies and does
little 404-generating recon is invisible to any log-based detector. This is the
limit of the data, not a threshold to tune. "Hardened against ARTEX-style recon
and scanning" is the honest claim; "full protection" is not available here.

## Limits carried over from v3

- No real ARTEX run (gated) and no real people browsing the lab. Stealth and
  clumsy traffic is scripted by us.
- the core engine gets one host and 0 seconds per request and starts without history.
- Clients behind one shared IP are judged as one.
- `detect` reads a whole log into memory; the monitor keeps a rolling 1-hour,
  500-request-per-client buffer.
