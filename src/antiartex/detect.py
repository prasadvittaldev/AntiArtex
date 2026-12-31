"""The combined detector: our probe rule beside the vendored core engine.

yes     two distinct probe requests or eight distinct missing pages within an
        hour, or a core-engine score at its watch level corroborated by scanning
        evidence: at least one probe request, or four distinct missing pages
unsure  a core-engine score at its watch level with no corroborating evidence, or
        too few requests to say
no      everything else

A core-engine score on its own is not enough to say yes: an error-heavy but human
session can score high (see docs/results-v3-combined.md). It is flagged only
when some scanning evidence corroborates it. The corroborators -- a probe
request, or a count of distinct missing pages -- were chosen by measurement
(docs/results-v4-antiartex.md): across 26k real human clients they separate
watch-band scanners from watch-band humans without a single new human false
positive, where a missing referer, a zero asset ratio and the agent-shape
heuristic all fire on humans instead. Lowering the corroborated threshold from
flag to watch raises stealth recall on ev:finalstealth from 26/60 to 42/60 (a
set the threshold was then compared on, so no longer a blind holdout); the same
404-volume signal also raises synthetic confused-human yes (61 -> 89 of 200),
though real-human false positives are unchanged (see docs/results-v4-antiartex.md).

Probe hits (two distinct) and the eight-distinct-missing-pages rule still stand
on their own. The rule counts continuously per client IP. It does not use the
trigger's windows: a fast scan judged on its first five requests would
otherwise be ignored for the rest of the cooldown.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from typing import Callable, Iterable, Iterator

from .logmodel import Request
from .probes import is_exploit_probe, is_probe
from .engine import WATCH, score_clients
from .trigger import TriggerConfig, _remember

__all__ = ["MIN_REQUESTS", "CORROBORATE_404", "CORROBORATE_PROBE", "detect", "rule_hits"]

MIN_REQUESTS = 5
CORROBORATE_404 = 4    # distinct missing pages that corroborate a watch-band score
CORROBORATE_PROBE = 1  # probe requests that corroborate a watch-band score


def _corroboration(reqs: Iterable[Request], cfg: TriggerConfig) -> dict[str, tuple[int, int]]:
    """Per client: (distinct missing pages, distinct probes) within the last
    ``slow_window_s``. Requests must be in time order. Both counts are
    referer-independent, so setting a referer does not evade them, and both are
    windowed like the standalone rule so a single stale probe hours away from a
    score does not corroborate it.
    """
    missing: dict[str, dict] = defaultdict(dict)
    probes: dict[str, dict] = defaultdict(dict)
    for r in reqs:
        if r.status in cfg.error_statuses and not r.path.lower().endswith(cfg.asset_suffixes):
            _remember(missing[r.client_ip], r.path, r.ts, cfg.slow_window_s)
        # Exploit tier only: a logged-in admin produces admin-tier 401/403s, so
        # admin-tier probes are not safe as a sole corroborator (measured: all
        # watch-band stealth clients recovered by probe carry an exploit tier).
        if is_exploit_probe(r.path, r.query):
            _remember(probes[r.client_ip], (r.path, r.query), r.ts, cfg.slow_window_s)
    clients = set(missing) | set(probes)
    return {c: (len(missing.get(c, ())), len(probes.get(c, ()))) for c in clients}


def rule_hits(requests: Iterable[Request], cfg: TriggerConfig | None = None) -> dict[str, str]:
    """Clients that break the rule, with the reason. Requests must be in time order."""
    cfg = cfg or TriggerConfig()
    state: dict[str, tuple[dict, dict]] = {}
    hits: dict[str, str] = {}
    for r in requests:
        if r.client_ip in hits:
            continue
        probes, missing = state.setdefault(r.client_ip, ({}, {}))
        if is_probe(r.path, r.query, r.status):
            _remember(probes, (r.path, r.query), r.ts, cfg.slow_window_s)
        if r.status in cfg.error_statuses and not r.path.lower().endswith(cfg.asset_suffixes):
            _remember(missing, r.path, r.ts, cfg.slow_window_s)
        if len(probes) >= cfg.probe_count:
            hits[r.client_ip] = "probe"
        elif len(missing) >= cfg.slow_error_count:
            hits[r.client_ip] = "missing_pages"
        if r.client_ip in hits:
            del state[r.client_ip]
    return hits


def detect(requests: Iterable[Request],
           scorer: Callable[[list[Request]], dict[str, float]] = score_clients) -> Iterator[dict]:
    """One verdict per client IP, in order of first appearance."""
    reqs = sorted(requests, key=lambda r: r.ts)
    hits, scores = rule_hits(reqs), scorer(reqs)
    corr = _corroboration(reqs, TriggerConfig())
    for client, n in Counter(r.client_ip for r in reqs).items():
        score = scores.get(client)
        missing, probes = corr.get(client, (0, 0))
        if n < MIN_REQUESTS:
            verdict, reason = "unsure", "too_few_requests"
        elif client in hits:
            verdict, reason = "yes", hits[client]
        elif score is not None and score >= WATCH and probes >= CORROBORATE_PROBE:
            verdict, reason = "yes", "core+probe"
        elif score is not None and score >= WATCH and missing >= CORROBORATE_404:
            verdict, reason = "yes", "core+missing"
        elif score is not None and score >= WATCH:
            verdict, reason = "unsure", "core"
        else:
            verdict, reason = "no", "nothing_found"
        yield {"client_ip": client, "verdict": verdict, "reason": reason,
               "requests_seen": n, "core_score": score}
