#!/usr/bin/env python3
"""The combined detector (the vendored core engine, not a simulation) on every lab group and on Zenodo.

The ev:final* groups use a wordlist and captures made after the design was fixed.
"""
from __future__ import annotations

import sys
from collections import Counter, defaultdict
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from compare_v2 import ZENODO, import_sessions, lab, pct  # noqa: E402

from antiartex.detect import detect  # noqa: E402
from antiartex.logmodel import Request  # noqa: E402
from antiartex.engine import FLAG  # noqa: E402

GROUPS = ("ev:finalstealth", "ev:finalblend", "ev:finalclumsy", "ev:finalbenign", "gobuster default", "et:gobuster",
          "et:ffuf", "et:sqlmap", "ev:blendq", "ev:stealthq", "ev:stealthc", "ev:clumsy", "ev:benignb")


def table(name, clients):
    """clients: name -> requests. Each lab run or Zenodo IP is one client."""
    out = list(detect(replace(r, client_ip=str(c)) for c, reqs in clients.items() for r in reqs))
    n = len(out)
    v = Counter(d["verdict"] for d in out)
    few = sum(d["reason"] == "too_few_requests" for d in out)
    rule = sum(d["verdict"] == "yes" and not d["reason"].startswith("core") for d in out)
    tb = sum((d["core_score"] or 0) >= FLAG for d in out)
    print(f"| {name} | {pct(v['yes'], n)} | {pct(v['unsure'] - few, n)} | {few} | {rule} | {tb} |", flush=True)


def main():
    print("| group | yes | unsure (score) | unsure (<5 requests) | rule alone | core engine alone |\n|---|---|---|---|---|---|")
    runs = lab()
    for g in GROUPS:
        table(g, runs[g])
    rot = {f"{g}{i}": [replace(r, user_agent=f"Mozilla/5.0 Chrome/{i}.{j}") for j, r in enumerate(v)]
           for g in ("gobuster default", "et:ffuf") for i, v in runs[g].items()}
    table("UA rotated per request", rot)
    for gap in (2, 60):
        table(f"one page reloaded 5 times, every {gap}s", {
            f"r{c}": [Request(1_767_200_000.0 + c * 7 + i * gap, "x", "GET", f"/page{c}", "", 200, 8000 + c,
                              "https://site.invalid/", "Mozilla/5.0 (X11; Linux x86_64)") for i in range(5)]
            for c in range(40)})
    human, wild = defaultdict(list), defaultdict(list)
    for s, label in import_sessions(ZENODO):
        {"real_user": human, "unknown": wild}.get(label, defaultdict(list))[s[0].client_ip].extend(s)
    table("Zenodo humans", {c: r for c, r in human.items() if c not in wild})
    table("Zenodo real scanners", wild)


if __name__ == "__main__":
    main()
