"""Assemble labelled windows into Laya training rows and leakage-safe splits.

A Sample is a triggered Window plus the metadata the split needs: its label,
its group (the run or session it came from — the unit that must never span
splits), the tool/source/site it came from, and whether it is synthetic.
"""
from __future__ import annotations

import random
from collections import defaultdict
from dataclasses import dataclass
from typing import Iterable, Iterator

from .summary import summarize
from .trigger import TriggerConfig, TriggerEngine, Window

__all__ = ["Sample", "INSTRUCTIONS", "CRITERIA", "build_rows", "split", "windows_from_sources"]

INSTRUCTIONS = (
    "This is a summary of one client's recent HTTP requests to a web server, "
    "triggered by errors or a high request rate. Decide whether the client is a "
    "real human using a browser (real_user) or an automated client such as a "
    "scanner, brute-forcer, scraper or attack agent (bot)."
)
CRITERIA = {
    "real_user": "A human browsing with a normal web browser.",
    "bot": "Any automated client: scanner, fuzzer, brute-forcer, scraper or attack agent.",
}


@dataclass
class Sample:
    window: Window
    label: str
    group: str
    tool: str | None = None
    source: str = "lab"
    site: str | None = None
    synthetic: bool = False


def build_rows(samples: Iterable[Sample]) -> list[dict]:
    rows = []
    for s in samples:
        rows.append({
            "state": summarize(s.window),
            "questions": {
                "is_bot": {
                    "type": "choice",
                    "instructions": INSTRUCTIONS,
                    "criteria": dict(CRITERIA),
                }
            },
            "expected": {"is_bot": s.label},
        })
    return rows


def split(samples: Iterable[Sample], held_out_tools: tuple[str, ...] = (),
          held_out_site: str | None = None, val_frac: float = 0.15,
          seed: int = 0) -> dict[str, list[Sample]]:
    """Partition by group. Held-out tools/site form the test set; synthetic
    samples never enter test; remaining groups split train/val by group."""
    rng = random.Random(seed)
    groups: dict[str, list[Sample]] = defaultdict(list)
    for s in samples:
        groups[s.group].append(s)

    out = {"train": [], "val": [], "test": []}
    for items in groups.values():
        head = items[0]
        is_held = (head.tool in held_out_tools) or (
            held_out_site is not None and head.site == held_out_site)
        if is_held and not head.synthetic:
            out["test"].extend(items)
        elif rng.random() < val_frac:
            out["val"].extend(items)
        else:
            out["train"].extend(items)
    return out


def windows_from_sources(
    sources: Iterable[tuple[Iterable, dict]],
    config: TriggerConfig | None = None,
) -> Iterator[Sample]:
    """Run the trigger over each source's request stream; emit a Sample for
    every trigger-firing window. Each source is (requests, meta) where meta has
    label, group, and optionally tool/source/site/synthetic."""
    for requests, meta in sources:
        eng = TriggerEngine(config)
        windows = []
        for r in requests:
            w = eng.feed(r)
            if w is not None:
                windows.append(w)
        windows.extend(w for w in eng.flush() if w.judged)
        for w in windows:
            yield Sample(
                window=w,
                label=meta["label"],
                group=meta["group"],
                tool=meta.get("tool"),
                source=meta.get("source", "lab"),
                site=meta.get("site"),
                synthetic=meta.get("synthetic", False),
            )
