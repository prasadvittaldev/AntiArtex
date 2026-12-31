"""The request record and a parser for the nginx/Apache "combined" log format.

Only the request line, status, size, referer, user agent and time are kept.
Request bodies and most headers are never parsed or stored.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime

__all__ = ["Request", "parse_combined"]


@dataclass
class Request:
    ts: float
    client_ip: str
    method: str
    path: str
    query: str
    status: int
    bytes: int
    referer: str | None
    user_agent: str
    run_id: str | None = None
    label: str | None = None
    synthetic: bool = False


# host - user [time] "METHOD target PROTO" status bytes "referer" "ua" [optional "xff"]
_COMBINED = re.compile(
    r'^(?P<host>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<target>[^"]*?) (?P<proto>HTTP/[0-9.]+)" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-) '
    r'"(?P<referer>[^"]*)" "(?P<ua>[^"]*)"'
    r'(?: "(?P<xff>[^"]*)")?\s*$'
)

_TIME_FMT = "%d/%b/%Y:%H:%M:%S %z"


def parse_combined(line: str, xff: bool = False) -> Request | None:
    """Parse one combined-format line, or return None if it does not match.

    With ``xff=True`` an extra trailing quoted field is read as
    ``X-Forwarded-For`` and its first hop becomes the client address.
    """
    m = _COMBINED.match(line.rstrip("\n"))
    if m is None:
        return None
    try:
        ts = datetime.strptime(m["time"], _TIME_FMT).timestamp()
    except ValueError:
        return None

    target = m["target"]
    path, _, query = target.partition("?")

    client_ip = m["host"]
    if xff and m["xff"] and m["xff"] not in ("", "-"):
        client_ip = m["xff"].split(",")[0].strip()

    referer = m["referer"]
    referer = None if referer in ("", "-") else referer

    raw_bytes = m["bytes"]
    return Request(
        ts=ts,
        client_ip=client_ip,
        method=m["method"],
        path=path,
        query=query,
        status=int(m["status"]),
        bytes=0 if raw_bytes == "-" else int(raw_bytes),
        referer=referer,
        user_agent=m["ua"],
    )
