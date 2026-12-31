# Combined detector: our rule plus patched the core engine

2026-12-30, updated 2026-12-31. Reproduce: `bash third_party/core/build.sh`, then
`uv run python scripts/eval_combined.py`. This runs the patched C code. The numbers in
`results-v2-core.md` came from a simulation.

**2026-12-31:** a core-engine flag score now requires 4+ distinct missing pages to corroborate it
before `yes` (an uncorroborated flag is `unsure`). This halves the clumsy-user and
confused-human false positives without touching stealth recall or scanner detection. See
Limits for the correction to the earlier confused-human analysis.

`uv run python -m antiartex.cli detect LOG` prints one verdict per client IP:

- **yes**: 2+ distinct probe requests or 8+ distinct missing pages within an hour, or a
  the core engine score of 0.9579 or more **corroborated by 4+ distinct missing pages**
- **unsure**: a core-engine score of 0.3754 or more (including a flag score with fewer than 4
  distinct missing pages to corroborate it), or fewer than 5 requests
- **no**: everything else

A the core engine flag score on its own no longer says yes: an error-heavy but human session can
score high, so it is acted on only when some scanning evidence (distinct missing pages)
corroborates it. Probe hits and the 8-distinct-missing-pages rule still stand alone. See
the Limits section for why.

## The patch

`third_party/core/rescore-identity.patch`, against the core engine bd92a30 (Apache-2.0). Both
options are off by default, and the core engine's own golden test gives unchanged decisions.

- `--rescore`: score a session again every k requests
- `--identity ip`: a session is host + IP, without the user agent

Tested with the address and undefined-behaviour sanitizers, including a restart in the
middle of a session. the core engine's `lightgbm` lockstep and `fail2ban` checks were skipped
because those tools are not installed.

## Results

The four `final` groups use a wordlist (SecLists raft-small-files) and captures made
after the design was fixed. Nothing was tuned on them.

| group | yes | unsure (score) | rule alone | the core engine alone |
|---|---|---|---|---|
| **final stealth** | **26/60 (43%)** | 31/60 | 4 | 26 |
| **final blend** | **59/60 (98%)** | 0/60 | 57 | 59 |
| **final clumsy user** | **6/60 (10%)** | 39/60 | 0 | 11 |
| **final benign** | **0/60** | 0/60 | 0 | 0 |
| gobuster, ffuf | 54/54 | 0 | 54 | 54 |
| sqlmap | 12/12 | 0 | 12 | 0 |
| stealth, quickhits | 18/40 | 20/40 | 12 | 26 |
| stealth, common | 17/40 | 19/40 | 6 | 18 |
| clumsy user, earlier capture | 1/40 | 28/40 | 0 | 6 |
| user agent changed on every request | 42/42 | 0 | 42 | 42 |
| Zenodo clients labelled human | 5/26,081 (0.02%) | 1,144 (4.4%) | 3 | 27 |
| Zenodo real scanners | 28/31, other 3 have under 5 requests | 0 | 28 | 28 |

3,257 further Zenodo human clients are unsure only because they made fewer than 5 requests.
Corroboration (a core-engine flag needs 4+ distinct missing pages) changed only the combined
`yes`/`unsure` split, never the `rule alone` or `the core engine alone` component columns. Before it,
final clumsy was 11/60, stealth quickhits 27/40, stealth common 19/40, clumsy earlier 6/40,
and Zenodo humans 28/26,081 (0.11%); final-stealth recall and every scanner row are unchanged.

## What this means

- the core engine supplies almost all stealth detection, and before corroboration it also supplied
  almost all false alarms. Requiring a flag score to be corroborated by 4+ distinct missing
  pages removes about half the clumsy-user and Zenodo-human false positives (final clumsy
  11→6, Zenodo humans 28→5) while leaving final-stealth recall unchanged at 26/60 — stealth
  scanners hit many distinct missing pages, confused humans do not.
- `reason` separates a rule hit (`probe`, `missing_pages`) from a corroborated the core engine flag
  (`core`). An uncorroborated flag — fewer than 4 distinct missing pages — is now `unsure`,
  not `yes`, so a core-engine-only hit is never a standalone `yes`.
- Reloading one page 5 times 2 seconds apart is unsure (40 of 40, synthetic). A high the core engine
  score with no missing pages, such as a short no-referer session, is also unsure, not yes.

## Limits

- Stealth and clumsy traffic is scripted by us and differs only slightly: both make about
  10-12% errors. No real AI agent and no real people.
- Zenodo humans are labelled by user agent, and the rule's own probe patterns removed the
  31 scanners from that group, so its low count there is partly by construction.
- Combined logs have no host or request time. the core engine gets one host and 0 seconds, and
  starts without history.
- Clients behind one shared IP are judged as one.
- Confused-human false positives. An earlier version of this section claimed the
  `missing_pages` rule hard-flagged 13.5% of synthetic confused humans and proposed
  corroborating that rule with a core-engine watch score. That was wrong twice over. First, the
  driver was mostly **the core engine**, not `missing_pages`: over 200 `synth_confused` sessions the
  old detector said `yes` to 112, of which ~90 were the core engine flags and only ~22 were
  `missing_pages` (all of which also had a high the core engine score) — so corroborating the rule
  with the core engine would have changed nothing. Second, the `synth_confused` generator was itself
  the v1 missing-referer artefact: it emitted relative referers, a constant byte count and
  near-epoch timestamps, so even a clean all-200 browse scored the core engine ~0.90. Both are now
  fixed. The generator uses full-URL referers, realistic sizes and recent timestamps, so a
  clean browse no longer false-`yes`es; and a core-engine flag must be corroborated by 4+
  distinct missing pages (scanning evidence) before `yes`. Synthetic confused-human `yes`
  fell from 112 to 61 of 200; on real data Zenodo-human `yes` fell from 28 to 5
  (0.11%→0.02%), with no change to stealth recall or to gobuster/ffuf/sqlmap/real scanners.
  The residual is the `mistyped` case: a human who types 5+ distinct wrong URLs is
  indistinguishable from directory-busting in an access log, and still flags.
- `detect` reads a whole log into memory. It is a batch tool, not a live monitor.
