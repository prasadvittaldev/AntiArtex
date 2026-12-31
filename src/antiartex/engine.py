"""Score clients with the vendored core engine (antiartex-core).

Requests are rewritten to the engine's own log format in a temporary file, with a
neutral client id, and scored every 5 requests per client IP.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from .logmodel import Request

__all__ = ["DEFAULT_DIR", "FLAG", "WATCH", "score_clients"]

DEFAULT_DIR = Path(os.environ.get("ANTIARTEX_CORE")
                   or Path(__file__).resolve().parents[2] / "antiartex-core" / "build")
FLAG, WATCH = 0.9579, 0.3754  # the core engine's published thresholds

_UNSAFE = re.compile(r'["\x00-\x1f\x7f]')
_MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def _clean(text: str) -> str:
    """No quote or control character may end a field or a line early."""
    return _UNSAFE.sub(lambda m: f"%{ord(m[0]):02X}", text)


def _line(r: Request, ident: str) -> bytes:
    t = datetime.fromtimestamp(r.ts, timezone.utc)
    stamp = f"{t.day:02d}/{_MONTHS[t.month - 1]}/{t:%Y:%H:%M:%S} +0000"
    target = _clean(r.path + (f"?{r.query}" if r.query else "")).replace(" ", "%20")
    return (f'site.invalid {ident} - - [{stamp}] "{r.method} {target} HTTP/1.1" {r.status} {r.bytes} '
            f'"{_clean(r.referer or "-")}" "{_clean(r.user_agent or "-")}" rt=0.000 urt=-\n').encode()


def score_clients(requests: Iterable[Request], directory: Path | None = None) -> dict[str, float]:
    """Highest score per client; clients with fewer than 5 requests in a session are absent."""
    d = Path(directory or DEFAULT_DIR)
    ids: dict[str, str] = {}
    by_offset: dict[int, str] = {}
    with tempfile.TemporaryDirectory(prefix="antiartex-") as tmp:
        log, names, offset = Path(tmp, "access.log"), Path(tmp, "names.txt"), 0
        names.write_text("site.invalid\n")
        with open(log, "wb") as f:
            for r in sorted(requests, key=lambda r: r.ts):
                line = _line(r, ids.setdefault(r.client_ip, f"c{len(ids)}"))
                by_offset[offset] = r.client_ip
                offset += len(line)
                f.write(line)
        p = subprocess.run(
            [str(d / "tinybotd"), "--log", str(log), "--model", str(d / "core-v1-k5.txt"),
             "--path-table", str(d / "path-table-v2.tsv"), "--server-names", str(names),
             "--rescore", "--identity", "ip", "--max-sessions", "0", "--out", "-"],
            capture_output=True, text=True)
    if p.returncode:
        raise RuntimeError(f"tinybotd failed: {p.stderr.strip()[-500:]}")
    best: dict[str, float] = {}
    for line in p.stdout.splitlines():
        dec = json.loads(line)
        client = by_offset[dec["offset"]]
        best[client] = max(best.get(client, 0.0), dec["score"])
    return best
