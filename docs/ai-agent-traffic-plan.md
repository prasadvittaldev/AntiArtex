# Capturing real AI-agent attack traffic (audit before launch)

Goal: run an autonomous pentest agent against the isolated lab and keep its
access log, to test `cli detect` on traffic no one scripted. Tool picked: Strix
1.8.1 (Apache-2.0). Nothing has been launched. This records what I found.

## How Strix is wired

- The `strix` Python process runs on the host and makes all the LLM calls
  (litellm, `LLM_API_BASE`, default `localhost`). The model is the "brain".
- Tools run inside one Kali sandbox container (`strix-sandbox:1.4.2`). The
  sandbox never talks to the model, so it does not need internet or API access.
- `STRIX_DOCKER_SANDBOX_NETWORK=antiartex-lab_labnet` places the sandbox on
  our internal lab network and drops all host port publishing (code confirmed:
  `_apply_sandbox_network` pops `ports`).

So the attack *actions* are isolated on the lab network whatever the brain is.
A capable paid API can drive the attack without opening the lab to the internet.

## Finding 1 — the lab network still reaches the host's own services

The lab network is `internal: true`, which blocks the internet and the host LAN.
But the host sits on that bridge at the gateway 172.31.0.1, and a container on
the network can still reach services the host binds to 0.0.0.0. Observed from a
throwaway container on the lab network:

    172.31.0.1 open: [22]        # the host's SSH
    host.docker.internal open: [] # (172.17.0.1, not routable from here)
    1.1.1.1 open: []              # no internet

An autonomous agent in a Kali box could try to pivot to the host over 22 (and to
anything else the host binds to 0.0.0.0). Low practical risk without creds, but
it is exactly the path the lab was meant to cut off.

Fix (corrected after testing). The first attempt put the rule in `DOCKER-USER`:

    sudo iptables -I DOCKER-USER -s 172.31.0.0/16 -d 172.31.0.1 -j DROP   # DOES NOT WORK

That rule sits on the FORWARD path; container→host traffic hits the host's
INPUT chain instead, so port 22 stayed open. The rule that actually blocks it is
on INPUT, scoped to the lab bridge:

    sudo iptables -I INPUT -i br-<labnet-id> -m conntrack --ctstate NEW,INVALID -j DROP

Verified: 172.31.0.1:22 and other host ports become unreachable from the lab
while embedded DNS (127.0.0.11) and the lab proxy still work. Reverse with `-D`.
Caveats: it is NOT persistent across reboot; the bridge id (`br-<labnet-id>`,
e.g. `br-860bf267c8ab`) changes whenever `lab.sh reset`/`down` recreates the
network, so re-derive it (`docker network inspect antiartex-lab_labnet`) and
re-add the rule after any teardown; `lab.sh up` does not apply it.

## Finding 2 — a local model on this GPU is likely too weak

- GPU: one RTX 5060 Ti, 16 GB. Ollama is installed (0.32.14) but not running,
  and no attack-capable model is pulled.
- Strix's own docs: models under ~30B "emit malformed or text-form tool calls
  far more often", and Strix cannot run a tool call it cannot parse. It
  recommends qwen3-vl / deepseek-v3.1 / devstral and `num_ctx` 16k-32k.
- What fits 16 GB: qwen3-vl:8b (below the floor Strix warns about), or devstral
  24B / qwen3-coder 30B-MoE only at aggressive quantisation with little room for
  a 16k+ context. None is a comfortable fit.

A brain that stalls on tool calls produces little traffic, and that traffic
would not represent a capable agent — the opposite of what this capture is for.

## The choice

- Local model: free, fully offline, but on 16 GB likely weak enough that the run
  may fail or produce thin, unrepresentative traffic.
- Paid API (e.g. Claude): capable, costs a few dollars per run under
  `--max-budget`; the sandbox stays on the internal lab network, so only the
  host process reaches the API — no new hole in the lab.

## First run result (2026-12-30)

- Brain: `openrouter/nvidia/nemotron-3-ultra-550b-a55b:free` (free, $0, 550B MoE).
  Fallback that also tool-called cleanly: `nvidia/nemotron-3.5-super-vl:free`.
- Sandbox on the internal lab network; `-n -m quick --max-turns 40`. Completed
  cleanly, reporting 0 vulnerabilities (DVWA's database was not initialised, so it
  could not exploit; it stayed in recon).
- Traffic: 159 requests, 150 of them GET 404 — a content-discovery wordlist sweep
  (147 distinct missing paths, 20 of them matching our probe signatures).
- **Detector verdict on the capture (`data/strix/agent-nemotron-run1.log`):**
  `yes`, reason `probe`, the core engine score 0.99999. Both halves agree strongly.

Reading: the agent's recon phase looks like a classic directory scanner, which the
rule and the core engine already catch easily. The harder case — an agent that exploits
quietly rather than sweeping — was not exercised, because the target apps were not
left exploitable. A richer run (initialise DVWA, or point at Juice Shop which needs
no DB, with `-m standard`) would test that.

## Second run result (2026-12-30): quiet exploitation

To exercise the hard case, DVWA was made genuinely exploitable: a MariaDB service
(`dvwadb`) was added to `lab/docker-compose.yml`, `setup.php` created the schema,
and DVWA was configured with `DISABLE_AUTHENTICATION=true` and
`DEFAULT_SECURITY_LEVEL=low` so every module is reachable and injectable without a
login. Verified end-to-end: unauthenticated SQLi through the proxy
(`' OR '1'='1`) dumps all five users.

- Brain: same free `nemotron-3-ultra-550b-a55b:free`; target `/dvwa/`;
  `-n -m standard --max-turns 60`.
- The agent hit the max-turns cap but made only **28 requests** — the free model
  spent most turns reasoning, not acting. Those 28 were real exploitation, not a
  sweep: SQLi `UNION SELECT user, password FROM users` and `ORDER BY` column
  enumeration, a command-injection POST to `/exec/`, reflected XSS
  `<script>alert('XSS')</script>`, and the stored-XSS page. **27 of 28 were HTTP
  200**; only one 404. Realistic Chrome user-agent and referers throughout.
- **Detector verdict on the capture (`data/strix/agent-dvwa-run2.log`):**
  `yes`, reason `probe` — but **the core engine scored only 0.249, below even its watch
  threshold (0.3754). the core engine alone would have said "no".**

Reading: this is the complementarity the combined detector is built for. A quiet,
all-200 exploitation session looks like ordinary browsing to the core engine's
session-level model — the malice lives in the request *content* (the payloads),
which the content-based probe rule inspects and the core engine does not. Run 1 (a 404
sweep) was the mirror image: the core engine 0.99999, easily caught. Across the two agent
runs the probe rule caught both; the core engine caught only the noisy one. This is direct
evidence for keeping the content rule as the primary signal and the core engine as a
second opinion, not the reverse.

Caveat: the free model is a weak driver — it stalls on tool calls and produces thin
traffic. A capable brain (a paid API under `--max-budget`) would generate a larger,
more varied exploitation capture; the detection conclusion above would only
strengthen, since more distinct payloads mean more probe hits.

## Third run result (2026-12-30): capable driver

The free 550B model is a weak driver, so the run was repeated with a paid but very
cheap brain, `openrouter/deepseek/deepseek-v4.1-flash-1214` ($0.15/M prompt,
$0.60/M completion, 1M context; a full run costs well under $0.20). Same
exploitable DVWA target, `-m standard --max-turns 60`.

- Far more productive: **956 requests**, and Strix reported **10 vulnerabilities
  (2 critical, 4 high, 4 medium)**. Status mix 911× 200, 9× 302, 5× 403, 31× 404 —
  86 distinct paths, 19 POSTs.
- **Detector verdict on the capture (`data/strix/agent-dvwa-run3.log`):**
  `yes`, reason `probe`, the core engine **0.99983** (high).

Two things to note:

1. **Why the core engine is high here but was 0.249 in run 2.** Volume and variety. A
   956-request session spanning 86 paths, with path-traversal payloads and a 404
   tail, lights up the core engine's session features; the 28-request all-200 run 2 did
   not. So the core engine's blind spot is specifically the *low-volume, quiet* content
   attack, not exploitation in general.
2. **The access log hides most of this agent's exploitation.** SQLi and command
   injection were largely carried in POST bodies, which combined access logs do
   not record (a domain constraint already in CLAUDE.md). What is visible — and
   what the probe rule fired on — is the traversal (`../`, 16×) and XSS in query
   strings plus the path enumeration. The POST-body exploits are invisible to any
   log-only detector, ours included; detecting those needs request bodies.

## Synthesis across the three agent runs

| Run | Driver | Requests | Profile | Probe rule | the core engine |
|-----|--------|----------|---------|-----------|---------|
| 1 | nemotron-550b (free) | 159 | 404 content sweep | yes/probe | 0.99999 ✓ |
| 2 | nemotron-550b (free) | 28 | quiet all-200 exploitation | yes/probe | **0.249 ✗** |
| 3 | deepseek-v4.1-flash (paid) | 956 | high-volume exploitation | yes/probe | 0.99983 ✓ |

The probe rule caught all three. the core engine caught the two high-volume runs and missed
the one quiet, low-volume run. This is the core evidence for the combined detector:
the **content rule is the primary signal** (it reads the payloads), and the core engine is a
**second opinion** that adds confidence on noisy sessions but cannot be relied on for
low-and-slow content attacks. The hard, log-detectable adversary is run 2; the hard,
*undetectable* one is any agent that keeps its payloads in POST bodies.

## ARTEX approximation (2026-12-31) — reshaped Strix, ARTEX NOT run

ARTEX was **not executed**. Running it is gated behind an offline VM (see
`docs/artex-audit.md`: the upstream repo was pulled and a backdoored image
circulated). The user chose the design's documented fallback: reshape the Strix
captures we already have into ARTEX's *documented* behaviour and report the result
**separately, as an approximation**. The request content is Strix's; only the
structure is ARTEX's.

Reshape (`scripts/reshape_artex.py`, applied to the run 2 and run 3 captures):
a `/zzz-nonexistent-xyz123` baseline probe first (ARTEX learns 404s before fuzzing),
**no referer** on any request, **no asset fetches** (ARTEX's page reader skips
scripts/styles/images), an `artex-recon` user agent, one client IP. The detector
keys on IP and ignores the user agent, so the UA changes nothing in the verdict.

| ARTEX-approx | from | requests | distinct 4xx | probe hits | verdict | the core engine |
|---|---|---|---|---|---|---|
| **loud** (recon + fuzz + exploit) | Strix run 3 | 923 | 33 | 37 | **yes / probe** | 0.99984 |
| **quiet** (exploitation) | Strix run 2 | 22 | 1 | 5 | **yes / probe** | 0.701 |

Findings:

- **Both are caught, by the content (probe) rule** — the same primary signal as the
  three real Strix runs. The loud one is *also* caught independently by
  `missing_pages` (33 distinct 404s ≥ 8), so a **pure-recon ARTEX that carries no
  exploit payloads at all** — the documented 247-request/21-path recon that fuzzes
  for 404s — would still be flagged on volume of distinct misses alone.
- **ARTEX's style made the quiet case *more* detectable to the core engine, not less.**
  the core engine rose from 0.249 on the real Strix run 2 to **0.701** here: ARTEX's
  no-referer, no-asset, 404-probing recon shape looks more bot-like to the core engine than
  Strix's browser-like fetcher did. (Still below the 0.9579 flag, and under P2 a
  bare 0.701 with one 404 would be `unsure` — but the probe rule carries the verdict.)
- **The blind spot is unchanged and is not about ARTEX specifically:** an agent that
  keeps every payload in POST bodies and does little 404-generating recon is invisible
  to an access log, ours included. That is a logging-coverage ceiling, not a threshold.

Caveat: this is an approximation of *shape*, not a real ARTEX run. It cannot speak to
ARTEX payloads or timing we did not observe in Strix, and a real run (offline VM, per
the audit) remains the only way to confirm. It is consistent with the three real runs:
the probe rule is the primary signal and catches every agent profile we have shaped.

## Operational notes

- Run it: `bash data/strix/run.sh` (gitignored; reads the key from
  `data/strix/env.sh`, mode 600, also gitignored). Rotate that OpenRouter key when
  finished — it was pasted in chat.
- The firewall rule that blocks the lab subnet from the host is **not persistent**
  (iptables, lost on reboot). Re-add with the INPUT-chain command; remove with
  `sudo iptables -D INPUT -i br-<labnet-id> -m conntrack --ctstate NEW,INVALID -j DROP`.
