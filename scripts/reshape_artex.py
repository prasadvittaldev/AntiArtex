#!/usr/bin/env python3
"""Reshape a real Strix capture into ARTEX's *documented* behaviour.

This is the design's explicit fallback for ARTEX (docs/artex-audit.md): ARTEX is
NOT run here. We take a Strix capture's real request paths/statuses and re-emit
them with ARTEX's documented structural signatures, then run `cli detect` on the
result and report it SEPARATELY as an approximation.

ARTEX signatures applied (see the design's "ARTEX coverage" section):
  * a /zzz-nonexistent-xyz123 baseline probe before anything else (learns 404s),
  * no referer on any request,
  * no asset fetches (ARTEX's page reader skips scripts/styles/images),
  * an `artex-recon` user agent (the detector keys on IP and ignores this; kept
    for fidelity only),
  * a single client IP (one ARTEX instance; its 3 workers share the source IP).

Request CONTENT is Strix's, not ARTEX's own payloads; POST-body exploits remain
invisible to an access log either way. Usage:
    python scripts/reshape_artex.py IN.log OUT.log
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from antiartex.logmodel import parse_combined  # noqa: E402
from antiartex.trigger import _DEFAULT_ASSETS  # noqa: E402

ARTEX_IP = "172.31.0.11"
ARTEX_UA = "artex-recon"
BASELINE_PROBE = "/zzz-nonexistent-xyz123"


def _fmt(ts_line_time: str, method: str, target: str, status: int, nbytes) -> str:
    # one combined-format line: no referer ("-"), ARTEX UA, ARTEX IP
    b = nbytes if nbytes is not None else "-"
    return (f'{ARTEX_IP} - - [{ts_line_time}] "{method} {target} HTTP/1.1" '
            f'{status} {b} "-" "{ARTEX_UA}" "-"')


def reshape(in_path: Path, out_path: Path) -> tuple[int, int]:
    lines = in_path.read_text(errors="replace").splitlines()
    kept, times = [], []
    for ln in lines:
        r = parse_combined(ln)
        if r is None:
            continue
        # drop asset fetches: ARTEX's page reader never requests them
        if r.path.lower().endswith(_DEFAULT_ASSETS):
            continue
        # recover the original bracketed time string for faithful ordering
        t0 = ln.find("[") + 1
        t1 = ln.find("]")
        tstr = ln[t0:t1]
        target = r.path + (("?" + r.query) if r.query else "")
        kept.append((tstr, r.method, target, r.status, r.bytes))
        times.append(tstr)

    # prepend the baseline nonexistent-page probe, dated just before the first req
    first_time = times[0] if times else "30/Dec/2026:16:00:00 +0000"
    out = [_fmt(first_time, "GET", BASELINE_PROBE, 404, 153)]
    for tstr, method, target, status, nbytes in kept:
        out.append(_fmt(tstr, method, target, status, nbytes))

    out_path.write_text("\n".join(out) + "\n")
    return len(lines), len(out)


if __name__ == "__main__":
    src, dst = Path(sys.argv[1]), Path(sys.argv[2])
    n_in, n_out = reshape(src, dst)
    print(f"{src.name}: {n_in} lines in -> {n_out} ARTEX-shaped lines out ({dst})")
