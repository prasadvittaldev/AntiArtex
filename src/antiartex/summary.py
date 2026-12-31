"""Turn a Window into (a) numeric features for the baseline and (b) a short
text summary for the model.

The text is scrubbed of anything that identifies the site or the run — host,
date, IP, response size — so the model learns behaviour, not provenance. Long
or random path segments become ``<id>`` for both classes alike. The text is
kept under a token budget measured with a caller-supplied tokenizer (Laya's
own at model time); with none, a conservative built-in estimate is used.
"""
from __future__ import annotations

import re
import statistics
from collections import Counter

from .probes import is_probe
from .trigger import Window

__all__ = ["features", "scrub_path", "summarize"]

_ASSET = re.compile(r"\.(css|js|mjs|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|map)$", re.I)
_API_DOC = re.compile(
    r"(robots\.txt|sitemap\.xml|openapi|swagger|api-docs|/graphql|/graphiql)", re.I
)
_MADEUP = re.compile(r"(zzz|nonexist|notexist|[A-Za-z0-9]{12,})")
_HEXISH = re.compile(r"^[0-9a-f]{8,}$", re.I)
_LONGNUM = re.compile(r"^\d{5,}$")
_BURST_GAP_S = 2.0


def _is_asset(path: str) -> bool:
    return bool(_ASSET.search(path))


def scrub_path(path: str) -> str:
    """Replace random/opaque or over-long path segments with ``<id>``."""
    out = []
    for seg in path.split("/"):
        if not seg:
            out.append(seg)
            continue
        if len(seg) > 40 or _HEXISH.match(seg) or _LONGNUM.match(seg):
            out.append("<id>")
        else:
            out.append(seg)
    return "/".join(out)


def features(window: Window) -> dict[str, float]:
    reqs = window.requests
    n = len(reqs)
    ts = sorted(r.ts for r in reqs)
    gaps = [b - a for a, b in zip(ts, ts[1:])]
    statuses = [r.status for r in reqs]
    methods = Counter(r.method for r in reqs)
    paths = [r.path for r in reqs]
    uas = [r.user_agent for r in reqs]

    def frac(pred) -> float:
        return sum(1 for r in reqs if pred(r)) / n if n else 0.0

    uniq = len(set(paths))
    path_repeat = max(Counter(paths).values()) if paths else 0
    depths = [p.count("/") for p in paths]

    # a UA that changes on the request right after an error response
    ua_change_after_error = 0.0
    for prev, cur in zip(reqs, reqs[1:]):
        if prev.status in (401, 403, 404, 429) and cur.user_agent != prev.user_agent:
            ua_change_after_error = 1.0
            break

    asset_count = sum(1 for p in paths if _is_asset(p))
    api_doc = any(_API_DOC.search(p) for p in paths)
    api_doc_no_assets = 1.0 if (api_doc and asset_count == 0) else 0.0

    # a made-up probe path (404) that precedes a run of >=5 later 404s
    madeup = 0.0
    for i, r in enumerate(reqs):
        if r.status == 404 and _MADEUP.search(r.path):
            later_404 = sum(1 for x in reqs[i + 1:] if x.status == 404)
            if later_404 >= 5:
                madeup = 1.0
                break

    return {
        "requests": float(n),
        "duration": float(ts[-1] - ts[0]) if n > 1 else 0.0,
        "gap_median": float(statistics.median(gaps)) if gaps else 0.0,
        "gap_std": float(statistics.pstdev(gaps)) if len(gaps) > 1 else 0.0,
        "longest_pause": float(max(gaps)) if gaps else 0.0,
        "bursts": float(sum(1 for g in gaps if g > _BURST_GAP_S) + 1) if n else 0.0,
        "frac_2xx": frac(lambda r: 200 <= r.status < 300),
        "frac_3xx": frac(lambda r: 300 <= r.status < 400),
        "frac_4xx": frac(lambda r: 400 <= r.status < 500),
        "frac_5xx": frac(lambda r: 500 <= r.status < 600),
        "frac_get": methods.get("GET", 0) / n if n else 0.0,
        "frac_post": methods.get("POST", 0) / n if n else 0.0,
        "frac_head": methods.get("HEAD", 0) / n if n else 0.0,
        "frac_other": (n - methods.get("GET", 0) - methods.get("POST", 0)
                       - methods.get("HEAD", 0)) / n if n else 0.0,
        "frac_asset": asset_count / n if n else 0.0,
        "frac_referer": frac(lambda r: r.referer is not None),
        "unique_path_ratio": uniq / n if n else 0.0,
        "max_path_repeat": float(path_repeat),
        "depth_mean": float(statistics.mean(depths)) if depths else 0.0,
        "ua_count": float(len(set(uas))),
        "ua_change_after_error": ua_change_after_error,
        "api_doc_no_assets": api_doc_no_assets,
        "madeup_before_404": madeup,
        "probe_paths": float(len({(r.path, r.query) for r in reqs
                                  if is_probe(r.path, r.query, r.status)})),
        "missing_pages": float(len({r.path for r in reqs if not _is_asset(r.path)
                                    and r.status in (401, 403, 404, 429)})),
    }


def _approx_encode(s: str):
    # conservative: more of (whitespace words) and (chars / 3); paths split
    # into many BPE tokens, so chars/3 guards the real budget.
    words = len(s.split())
    return [0] * max(words, (len(s) + 2) // 3)


class _DefaultTok:
    def encode(self, s):
        return _approx_encode(s)


def _representative_paths(window: Window, limit: int) -> list[str]:
    """Errors first, near-duplicates collapsed, scrubbed."""
    seen = []
    ordered = sorted(window.requests, key=lambda r: (r.status < 400, r.ts))
    out = []
    for r in ordered:
        sp = scrub_path(r.path)
        key = (r.status, sp)
        if key in seen:
            continue
        seen.append(key)
        out.append(f" {r.status} {sp}")
        if len(out) >= limit:
            break
    return out


def summarize(window: Window, max_tokens: int = 300, tokenizer=None) -> str:
    tok = tokenizer if tokenizer is not None else _DefaultTok()
    f = features(window)

    def yn(x):
        return "yes" if x else "no"

    status_mix = Counter(r.status for r in window.requests)
    method_mix = Counter(r.method for r in window.requests)
    ua = max((r.user_agent for r in window.requests), key=len, default="")[:80]

    header = [
        f"requests={int(f['requests'])} span={f['duration']:.0f}s "
        f"gaps median={f['gap_median']:.1f}s std={f['gap_std']:.1f}s "
        f"longest_pause={f['longest_pause']:.0f}s bursts={int(f['bursts'])}",
        "status " + " ".join(f"{k}={v}" for k, v in status_mix.most_common()),
        "methods " + " ".join(f"{k}={v}" for k, v in method_mix.most_common()),
        f"assets={f['frac_asset']:.0%} referer={f['frac_referer']:.0%} "
        f"unique_paths={f['unique_path_ratio']:.2f} max_repeat={int(f['max_path_repeat'])} "
        f"depth_mean={f['depth_mean']:.1f}",
        f"user_agents={int(f['ua_count'])} "
        f"ua_changed_after_error={yn(f['ua_change_after_error'])} "
        f"api_docs_no_assets={yn(f['api_doc_no_assets'])} "
        f"madeup_before_404={yn(f['madeup_before_404'])}",
        f'ua="{ua}"',
    ]
    paths = _representative_paths(window, 12)

    def render(path_lines):
        body = header[:]
        if path_lines:
            body.append("paths:")
            body.extend(path_lines)
        return "\n".join(body)

    text = render(paths)
    while len(tok.encode(text)) > max_tokens and paths:
        paths = paths[:-1]
        text = render(paths)
    return text
