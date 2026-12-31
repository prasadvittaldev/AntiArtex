# AntiArtex v1: baseline and evasion checks

2026-12-30. CPU only, no Laya fine-tune. Reproduce with
`uv run python scripts/confound_checks.py --rebuild`, then `scripts/evasive_checks.py`.
Needs the Zenodo file in `data/zenodo/` and the captured lab log.

## Conclusions

1. The first GBT result was mostly a missing-referer detector. It catches 100% of
   default gobuster and curl traffic and **0%** once the bots send a referer.
2. On that data a two-line rule (no referer, at least half 4xx) also scores 100%,
   so the data cannot rank models against each other.
3. A stealthy scanner (12% probes, 2-20 s pauses) **never fired the trigger** in
   40 runs. No model behind the trigger can catch it.
4. No model tested is usable on evasive traffic. The GBT retrained on it flags 86%
   of benign lab browsing, so it learned the site rather than the attack.
5. The Zenodo "human" labels are unreliable exactly where they matter: at
   least 15 of 74 error-triggered "real user" windows (15 of 44 clients) are
   scanners, such as phpMyAdmin exploit probes, with a browser UA.

## Data

| source | label | windows | clients |
|---|---|---|---|
| lab, default tools | bot | 100 (all error trigger) | 100 runs |
| synthetic | human | 132 (all error trigger) | 132 |
| Zenodo | "human" by UA | 36,667 rate + 74 error | 8,874 |
| Zenodo | crawler by UA | 1,143 rate + 6 error | **8** |

Zenodo is split by client. Crawler recall rests on 8 clients and is not reported.

## GBT on default tools (median over 10 seeds)

| variant | gobuster (30 runs) | curl-fuzz | human clients flagged |
|---|---|---|---|
| all features | 1.000 | 1.000 | 0.001 |
| without referer | 1.000 | 1.000 | 0.003 (worst seed 0.036) |
| without referer, requests, duration | 1.000 | 1.000 | 0.003 (worst seed 0.041) |
| all features, bots' referer set to 0.98 | **0.000** | **0.000** | 0.001 |

30 of 30 gives a 95% lower bound of 0.886, below the 0.90 target.

## Evasive traffic: does it reach a model?

| group | runs | trigger fired | mean 4xx share |
|---|---|---|---|
| ffuf, gobuster (browser UA, referer, 0.3-2.3 s delay) | 12 each | 100% | 0.97-1.00 |
| sqlmap (same) | 12 | 67% | 0.40 (stored as 5xx) |
| scripted: spoof / slow | 40 each | 100% | 0.98 |
| scripted: blend (40% probes) | 40 | 95% | 0.31 |
| scripted: stealth (12% probes) | 40 | **0%** | 0.09 |
| benign control (no probes) | 40 | 0% | 0.00 |

## Evasive traffic: share flagged, trigger ignored (mean over 5 seeds)

"+ evasive" trains on the other evasive groups, never the one tested.

| model | training | ffuf / gobuster | sqlmap | blend | stealth | benign control | Zenodo error "humans" |
|---|---|---|---|---|---|---|---|
| GBT | default tools | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.033 |
| GBT | + evasive | 1.000 | 0.067 | 0.990 | 0.410 | **0.864** | 0.062 |
| text, UA masked | default tools | 1.000 | 0.017 | 0.885 | 0.030 | 0.000 | **0.216** |
| text, UA masked | + evasive | 1.000 | 0.067 | 1.000 | 0.645 | **0.859** | **0.346** |
| text, UA and paths masked | default tools | 1.000 | 0.067 | 0.960 | 0.035 | 0.000 | **0.337** |
| text, UA and paths masked | + evasive | 1.000 | 0.000 | 1.000 | 0.485 | 0.000 | **0.372** |
| rule: 4xx share >= 0.1 | none | 1.000 | 0.000 | 1.000 | 0.550 | 0.000 | 0.811 |

The text model (TF-IDF and logistic regression) holds up better against referer
spoofing, but a 4xx-share rule does about as well on the same bots. Both pay for it
on error-triggered "humans", so this is not evidence that text adds signal. The rule
column was scored on all 74 Zenodo windows; the models on each seed's test part.

## Limits

- The scripted levels are our own idea of evasion, not a real AI agent or ARTEX.
- The benign control is scripted too. There are no real people browsing the lab.
- Error-triggered Zenodo "humans" are 74 windows from 44 clients, with label noise.
- sqlmap hit one endpoint only. nikto made no requests (its image lacks
  `-Add-header`), and the hydra image could not be pulled.
- Lines with status 499 (our client timing out while sqlmap loaded the target) are
  dropped, about 1% of the scripted runs.

## Correction

Earlier notes blamed the 0.0/1.0 cutoffs on a validation set without Zenodo rows.
The cause was `fit_cutoffs`, which widened the unsure band up to its 15% limit.
Fixed in 8bde5a0.
