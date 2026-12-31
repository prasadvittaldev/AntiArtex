"""Import the Zenodo library-server logs (record 3477932) as human/bot data.

Two readers, because the dataset splits what we need across two files:

- ``import_sessions`` streams the raw request log ``public_v2.json`` and
  rebuilds request *sequences* (which Laya needs). That file carries no
  session id and no label, so we sessionize by (IP, user-agent) with an idle
  gap and label by a transparent crawler-UA rule. Label noise is the cost;
  certain-labelled human data comes from the lab and the synthetic generator.
- ``import_feature_rows`` reads ``simple_features.csv``, whose ``ROBOT``
  column *is* the dataset's own label, for the numeric baseline and for
  cross-checking our bot fraction.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Iterator

import ijson

from ..logmodel import Request
from ..probes import is_probe
from ..summary import scrub_path

__all__ = ["label_by_ua", "label_session", "import_sessions", "import_feature_rows"]

_CRAWLER_TOKENS = ("bot", "crawl", "spider", "slurp", "archiver", "mediapartners")
_IDLE_GAP_S = 1800.0


def label_by_ua(ua: str) -> str:
    low = ua.lower()
    if not low.strip():
        return "bot"
    if any(tok in low for tok in _CRAWLER_TOKENS):
        return "bot"
    return "real_user"


def label_session(reqs: list[Request]) -> str:
    """UA label, except that a browser UA asking for two or more distinct probe
    paths is ``unknown``: not trustworthy as human, not proven a bot."""
    label = label_by_ua(reqs[0].user_agent)
    if label == "real_user":
        probes = {(r.path, r.query) for r in reqs if is_probe(r.path, r.query, r.status)}
        if len(probes) >= 2:
            return "unknown"
    return label


def _to_request(entry: dict) -> Request | None:
    try:
        ts = datetime.strptime(entry["timestamp"], "%Y-%m-%dT%H:%M:%S.%fZ").timestamp()
    except (KeyError, ValueError):
        return None
    resource = entry.get("resource", "/") or "/"
    path, _, query = resource.partition("?")
    ref = entry.get("referrer") or None
    if ref in ("", "-"):
        ref = None
    try:
        status = int(entry.get("response", 0))
        nbytes = int(entry.get("bytes", 0))
    except (TypeError, ValueError):
        status, nbytes = 0, 0
    ua = entry.get("useragent", "")
    return Request(
        ts=ts, client_ip=entry.get("ip", ""), method=entry.get("method", "GET"),
        path=scrub_path(path), query=query, status=status, bytes=nbytes,
        referer=ref, user_agent=ua, label=label_by_ua(ua),
    )


def import_sessions(path: str | Path,
                    idle_gap_s: float = _IDLE_GAP_S) -> Iterator[tuple[list[Request], str]]:
    buckets: dict[tuple[str, str], list[Request]] = defaultdict(list)
    with open(path, "rb") as f:
        for _rid, entry in ijson.kvitems(f, ""):
            r = _to_request(entry)
            if r is not None:
                buckets[(r.client_ip, r.user_agent)].append(r)

    for reqs in buckets.values():
        reqs.sort(key=lambda r: r.ts)
        session: list[Request] = []
        for r in reqs:
            if session and r.ts - session[-1].ts > idle_gap_s:
                yield session, label_session(session)
                session = []
            session.append(r)
        if session:
            yield session, label_session(session)


def import_feature_rows(path: str | Path) -> Iterator[tuple[dict[str, float], str]]:
    import csv

    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            label = "bot" if str(row.get("ROBOT", "0")).strip() == "1" else "real_user"
            feats: dict[str, float] = {}
            for k, v in row.items():
                if k in ("ID", "ROBOT"):
                    continue
                try:
                    feats[k.lower()] = float(v)
                except (TypeError, ValueError):
                    pass
            feats["requests"] = float(row.get("NUMBER_OF_REQUESTS", 0) or 0)
            yield feats, label
