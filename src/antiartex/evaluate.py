"""Sliced evaluation against the spec's targets.

Reported never-pooled: bot recall per tool, human false-positive rate per
source, overall unsure rate, and p50/p95 verdict latency. ``meets_targets``
checks each held-out tool catches >=90% of bots, each human source stays
<=1% false positive, unsure <=15%, and p95 latency <=200 ms.
"""
from __future__ import annotations

import statistics
from dataclasses import dataclass, field

__all__ = ["EvalItem", "Report", "evaluate", "run_judge"]


@dataclass
class EvalItem:
    label: str                 # "bot" or "real_user"
    verdict: str               # "yes" | "no" | "unsure"
    prob: float
    tool: str | None = None
    source: str = "lab"
    site: str | None = None
    group: str | None = None
    latency_s: float = 0.0


@dataclass
class Report:
    bot_recall: dict[str, float]
    human_fpr: dict[str, float]
    human_client_flag_rate: dict[str, float]
    unsure_rate: float
    latency_p50: float
    latency_p95: float
    n: int
    targets: dict = field(default_factory=lambda: {
        "min_bot_recall": 0.90, "max_human_fpr": 0.01,
        "max_unsure": 0.15, "max_p95_latency_s": 0.20,
    })

    def meets_targets(self) -> bool:
        t = self.targets
        # An empty slice set cannot meet a target: refuse rather than pass by
        # vacuous truth (an untested model must not report "meets targets").
        if not self.bot_recall or min(self.bot_recall.values()) < t["min_bot_recall"]:
            return False
        if not self.human_fpr or max(self.human_fpr.values()) > t["max_human_fpr"]:
            return False
        if self.unsure_rate > t["max_unsure"]:
            return False
        if self.latency_p95 > t["max_p95_latency_s"]:
            return False
        return True

    def as_markdown(self) -> str:
        lines = ["| slice | metric | value |", "|---|---|---|"]
        for tool, r in sorted(self.bot_recall.items()):
            lines.append(f"| tool:{tool} | bot recall | {r:.3f} |")
        for src, f in sorted(self.human_fpr.items()):
            lines.append(f"| human:{src} | false positive | {f:.4f} |")
        lines.append(f"| all | unsure rate | {self.unsure_rate:.3f} |")
        lines.append(f"| all | latency p50/p95 s | {self.latency_p50:.3f}/{self.latency_p95:.3f} |")
        return "\n".join(lines)


def _pctile(values, q):
    if not values:
        return 0.0
    s = sorted(values)
    k = min(len(s) - 1, int(round(q * (len(s) - 1))))
    return s[k]


def evaluate(items: list[EvalItem]) -> Report:
    bots = [i for i in items if i.label == "bot"]
    humans = [i for i in items if i.label != "bot"]

    def by(group_items, keyfn, numfn):
        groups: dict[str, list] = {}
        for it in group_items:
            groups.setdefault(keyfn(it), []).append(it)
        return {k: sum(numfn(x) for x in v) / len(v) for k, v in groups.items()}

    bot_recall = by(bots, lambda i: i.tool or "unknown", lambda i: 1.0 if i.verdict == "yes" else 0.0)
    human_fpr = by(humans, lambda i: i.source, lambda i: 1.0 if i.verdict == "yes" else 0.0)

    # distinct human clients flagged at least once, per source
    flagged: dict[str, set] = {}
    seen: dict[str, set] = {}
    for h in humans:
        key = h.group or id(h)
        seen.setdefault(h.source, set()).add(key)
        if h.verdict == "yes":
            flagged.setdefault(h.source, set()).add(key)
    human_client_flag_rate = {
        src: len(flagged.get(src, set())) / len(ids) for src, ids in seen.items()
    }

    unsure_rate = sum(1 for i in items if i.verdict == "unsure") / len(items) if items else 0.0
    lat = [i.latency_s for i in items]
    return Report(
        bot_recall=bot_recall,
        human_fpr=human_fpr,
        human_client_flag_rate=human_client_flag_rate,
        unsure_rate=unsure_rate,
        latency_p50=_pctile(lat, 0.50),
        latency_p95=_pctile(lat, 0.95),
        n=len(items),
    )


def run_judge(judge, rows_with_meta) -> list[EvalItem]:
    """rows_with_meta: iterable of (summary_text, n_requests, meta dict)."""
    import time

    items = []
    for summary, n, meta in rows_with_meta:
        t0 = time.perf_counter()
        verdict, prob = judge.verdict(summary, n_requests=n)
        items.append(EvalItem(
            label=meta["label"], verdict=verdict, prob=prob,
            tool=meta.get("tool"), source=meta.get("source", "lab"),
            site=meta.get("site"), group=meta.get("group"),
            latency_s=time.perf_counter() - t0,
        ))
    return items
