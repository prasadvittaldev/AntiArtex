"""The ThreatDefence "reads the answers like an AI agent" heuristic, as a
comparator for the learned models. An agent can change every string it sends,
but it reads each answer, thinks, then asks again — three ways that shows in a
web log, none needing a user agent.
"""
from __future__ import annotations

from .summary import _API_DOC, _is_asset
from .trigger import Window

__all__ = ["reads_like_agent"]


def reads_like_agent(window: Window) -> bool:
    reqs = sorted(window.requests, key=lambda r: r.ts)
    if not reqs:
        return False
    assets = [r for r in reqs if _is_asset(r.path)]
    api = {r.path for r in reqs if _API_DOC.search(r.path)}
    ref_frac = sum(1 for r in reqs if r.referer) / len(reqs)

    # 1. API-description burst with no page assets
    if len(api) >= 3 and not assets:
        return True

    # 2. bursts with thinking pauses: >=5 pauses of 2-60s, >=10 paths, <10% referer
    gaps = [b.ts - a.ts for a, b in zip(reqs, reqs[1:])]
    pauses = sum(1 for g in gaps if 2.0 <= g <= 60.0)
    distinct = len({r.path for r in reqs})
    if pauses >= 5 and distinct >= 10 and ref_frac < 0.10:
        return True

    # 3. links followed 2-60s after a page, with no referer
    pages = [r for r in reqs if not _is_asset(r.path) and r.status == 200]
    follows = 0
    for r in reqs:
        if _is_asset(r.path) or r.referer is not None:
            continue
        if any(2.0 <= (r.ts - p.ts) <= 60.0 for p in pages if p.ts < r.ts):
            follows += 1
    return follows >= 3
