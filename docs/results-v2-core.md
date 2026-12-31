# Trigger v2 and the core engine comparison

2026-12-30. CPU only. Reproduce with
`uv run python scripts/compare_v2.py CORE_DIR` (the core engine bd92a30, unmodified model,
static build, run in a container without network).

## Conclusions

1. Best result: our probe rule combined with the core engine re-scored every 5 requests and
   keyed on IP only.
2. Our own tree is not worth keeping in its current form. It misses every plain
   gobuster and ffuf run, while the two-line rule catches them all. Its score for the
   same gobuster windows moves from 0.91 to 0.04 as Zenodo rows are added to training.
3. Stealthy scans are improved, not solved: 38-60% caught on independent wordlists,
   with 5 of 40 clumsy but harmless users flagged as well.

## Runs flagged end to end

Test wordlists come from SecLists and were not used to design or train anything.
"Rule" is trigger v2, then 2+ distinct probe requests or 8+ distinct missing pages.
the core engine is at its `flag` level (0.9579).

| detector | gobuster, ffuf (54 runs) | sqlmap (12) | blend, quickhits (40) | stealth, quickhits (40) | stealth, common (40) | clumsy user (40) | benign (80) | Zenodo clients (~13,050) |
|---|---|---|---|---|---|---|---|---|
| our tree with path features | 0 | 12 | 39 | 12 | 0 | 0 | 0 | 2 |
| our rule | 54 | 12 | 37 | 12 | 6 | 0 | 0 | 0 |
| the core engine as shipped | 54 | 0 | 15 | 4 | 2 | 2 | 0 | 8 |
| the core engine re-scored | 54 | 0 | 40 | 23 | 13 | 5 | 0 | 9 |
| the core engine re-scored, IP only | 54 | 0 | 40 | 23 | 13 | 5 | 0 | 15 |
| **our rule or the core engine re-scored, IP only** | **54** | **12** | **40** | **24** | **15** | **5** | **0** | **15 (0.12%)** |

Rotating the user agent on every request (42 gobuster and ffuf runs): the core engine as
shipped flags 0, keyed on IP it flags 42, and our trigger fires on 42.

## Real scanners found in Zenodo

31 clients had a browser UA and 2+ probe requests. All 31 were read by hand and are
scanners. They are now labelled `unknown` and kept out of the human data.

| detector | caught |
|---|---|
| trigger v2, 10-request minimum | 15 (reach the judge) |
| trigger v2, 5-request minimum | 28 (reach the judge) |
| the core engine as shipped | 24 |
| the core engine, IP only | 28 |

Our own rows are partly circular, because the same probe patterns selected these
clients. the core engine's are not.

## Improving the core engine

| change | evidence | needs retraining |
|---|---|---|
| re-score every 5 requests instead of once at request 5 | stealth 4 to 23 of 40; Zenodo flags 8 to 9; clumsy users 2 to 5 | no |
| track sessions by IP as well as IP + UA | UA rotation 0 to 42 of 42; Zenodo flags 9 to 15 | no |
| read the query string | sqlmap 0 of 12; the path-only model cannot see the injection | yes, or a rule beside it |
| check that the claimed referer was visited | not tested | yes |

The first two were simulated by rewriting the input log. They are not patches to its
C code. Do not use the `watch` level with re-scoring: it flags 24 of 40 clumsy users.

## Limits

- Lab and Zenodo logs have no request time, so the core engine got 0 for it, and it started
  cold with no per-host history. It may do better on a real nginx log.
- "Zenodo clients" are humans by UA only. The rule's 0 is partly by construction,
  since sessions with 2+ probes were removed from that group.
- Stealth and clumsy traffic is scripted by us, at about 10-12% errors each. No real
  AI agent and no real people.
- The rate trigger still sends 34% of Zenodo clients to the judge.
