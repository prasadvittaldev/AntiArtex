#!/usr/bin/env python3
"""v1 real-data run. Build a dataset from captured lab attacks (curl-fuzz =
train tool, gobuster = held-out test tool, disjoint wordlists) + Zenodo humans
+ synthetic confused humans; run the GBT baseline and the agent-rule FIRST
(the mandated checkpoint), THEN fine-tune Laya; fit cutoffs on val; evaluate
all three on the same held-out slices; write docs/results-v1.md.

On hold: docs/results-v1-baseline.md shows this data cannot rank models, so do
not spend GPU time here until the data is fixed.

Not product code — a pipeline driver. Run: uv run python scripts/train_v1.py
"""
from __future__ import annotations

import json
import sys
import tempfile
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from antiartex.agentrule import reads_like_agent
from antiartex.baseline import predict_proba, train_baseline
from antiartex.capture.classic import filter_run_id
from antiartex.capture.humans import synth_confused
from antiartex.capture.zenodo import import_sessions
from antiartex.dataset import Sample, build_rows
from antiartex.evaluate import EvalItem, evaluate
from antiartex.judge import Judge, fit_cutoffs
from antiartex.summary import features, summarize
from antiartex.train_laya import finetune_judge
from antiartex.trigger import TriggerConfig, TriggerEngine

REPO = Path(__file__).resolve().parents[1]
LOG = REPO / "lab" / "logs" / "access.log"
ZENODO = REPO / "data" / "zenodo" / "public_v2.json"
ZEN_MAX = 60000


def windows_of(requests, cfg):
    eng = TriggerEngine(cfg)
    out = [w for r in requests if (w := eng.feed(r))]  # feed() only returns judged, >=min
    out += [w for w in eng.flush() if w.judged]
    return out


def verdict_of(p, lower, upper):
    if p >= upper:
        return "yes"
    if p <= lower:
        return "no"
    return "unsure"


def eval_on(test, prob_of_window, lower, upper):
    items = []
    for s in test:
        p = prob_of_window(s.window)
        items.append(EvalItem(label=s.label, verdict=verdict_of(p, lower, upper),
                              prob=p, tool=s.tool, source=s.source,
                              site=s.site, group=s.group, latency_s=0.0))
    return evaluate(items)


def collect():
    cfg = TriggerConfig()
    samples: list[Sample] = []
    sizes = Counter()

    # 1. bots from captured lab attacks (tags from the generated run files)
    cf_tags = [p.stem for p in sorted((REPO / "captures" / "runs").glob("cf_*.txt"))]
    gb_tags = [p.stem for p in sorted((REPO / "captures" / "gb").glob("gb_*.txt"))]
    for tag, tool in [(t, "curlfuzz") for t in cf_tags] + [(t, "gobuster") for t in gb_tags]:
        for w in windows_of(filter_run_id(LOG, tag), cfg):
            samples.append(Sample(w, "bot", group=tag, tool=tool, source="lab", site="lab"))
            sizes[len(w.requests)] += 1

    # 2. synthetic confused humans (train/val only)
    for i, sess in enumerate(synth_confused("lab", n=400, seed=42)):
        for w in windows_of(sess, cfg):
            samples.append(Sample(w, "real_user", group=f"synth{i}", source="synth",
                                  site="synth", synthetic=True))

    # 3. Zenodo real humans + crawler bots, trigger-firing only
    if ZENODO.exists():
        seen = 0
        for sess, label in import_sessions(ZENODO):
            seen += 1
            if seen > ZEN_MAX:
                break
            if label == "unknown":
                continue
            for w in windows_of(sess, cfg):
                samples.append(Sample(w, label, group=f"z{sess[0].client_ip}",  # by client, not session
                                      tool="crawler" if label == "bot" else None,
                                      source="zenodo", site="zenodo"))
    return samples, sizes


def split(samples, val_frac=0.15, seed=0):
    import random
    rng = random.Random(seed)
    groups: dict[str, list[Sample]] = {}
    for s in samples:
        groups.setdefault(s.group, []).append(s)
    out = {"train": [], "val": [], "test": []}
    for g, items in groups.items():
        head = items[0]
        if head.tool == "gobuster":                       # held-out test tool
            out["test"].extend(items)
        elif head.source == "zenodo":                     # keep real humans in test; split by group
            u = rng.random()
            out["train" if u < 0.5 else "val" if u < 0.7 else "test"].extend(items)
        elif rng.random() < val_frac:
            out["val"].extend(items)
        else:
            out["train"].extend(items)
    return out


def table(parts):
    cells = Counter()
    for sp, items in parts.items():
        for s in items:
            cells[(s.label, s.source, sp)] += 1
    lines = ["| label | source | split | n |", "|---|---|---|---|"]
    for (lbl, src, sp), n in sorted(cells.items()):
        lines.append(f"| {lbl} | {src} | {sp} | {n} |")
    return "\n".join(lines)


def main():
    samples, sizes = collect()
    print(f"bot window sizes (len -> count): {dict(sorted(sizes.items()))}")
    parts = split(samples)
    tbl = table(parts)
    print(tbl)
    nb_test = sum(1 for s in parts["test"] if s.label == "bot")
    nh_test = sum(1 for s in parts["test"] if s.label != "bot")
    print(f"test: {nb_test} bot, {nh_test} human")
    if not parts["train"] or nb_test == 0:
        print("insufficient data; aborting", file=sys.stderr)
        return 1

    # ---- baseline + agent-rule FIRST (mandated checkpoint) ----
    tr_feats = [features(s.window) for s in parts["train"]]
    tr_labels = [s.label for s in parts["train"]]
    base = train_baseline(tr_feats, tr_labels)
    val = parts["val"] or parts["train"]
    vb = [predict_proba(base, features(s.window)) for s in val]
    vl = [s.label for s in val]
    try:
        blo, bup = fit_cutoffs(vb, vl)
    except ValueError:
        blo, bup = 0.4, 0.6
    base_report = eval_on(parts["test"], lambda w: predict_proba(base, features(w)), blo, bup)
    rule_report = eval_on(parts["test"], lambda w: 1.0 if reads_like_agent(w) else 0.0, 0.5, 0.5)

    print("\n== BASELINE (GBT) ==\n" + base_report.as_markdown())
    print("\n== AGENT-RULE ==\n" + rule_report.as_markdown())

    # ---- Laya fine-tune ----
    with tempfile.TemporaryDirectory() as td:
        tj, vj = Path(td) / "train.jsonl", Path(td) / "val.jsonl"
        tj.write_text("\n".join(json.dumps(r) for r in build_rows(parts["train"])))
        vrows = build_rows(parts["val"]) or build_rows(parts["train"][:5])
        vj.write_text("\n".join(json.dumps(r) for r in vrows))
        out_dir = REPO / "checkpoints" / "judge-v1"
        print("\nfine-tuning Laya...")
        finetune_judge(tj, out_dir, eval_jsonl=vj)

        judge0 = Judge.from_checkpoint(str(out_dir), lower=0.0, upper=1.0)
        vp = [judge0.prob_fn(summarize(s.window)) for s in val]
        try:
            llo, lup = fit_cutoffs(vp, vl)
        except ValueError as e:
            print(f"laya cutoff fallback: {e}")
            llo, lup = 0.4, 0.6
        laya_report = eval_on(parts["test"], lambda w: judge0.prob_fn(summarize(w)), llo, lup)
        print(f"\nlaya cutoffs: {llo:.3f}/{lup:.3f}")
        print("== LAYA ==\n" + laya_report.as_markdown())

        md = [
            "# ArcNetShield v1 results (real lab attacks + Zenodo + synthetic)",
            "",
            "## Data (label x source x split)", "", tbl, "",
            f"- bot window sizes: {dict(sorted(sizes.items()))}",
            f"- test slice: {nb_test} bot windows, {nh_test} human windows",
            f"- baseline cutoffs {blo:.3f}/{bup:.3f}; laya cutoffs {llo:.3f}/{lup:.3f}",
            "",
            "## Laya (fine-tuned judge)", "", laya_report.as_markdown(),
            f"\nmeets spec targets: **{laya_report.meets_targets()}** "
            f"(n small — see test slice counts; the <1% human-FPR target cannot be "
            "shown without hundreds of human test clients)",
            "",
            "## GBT baseline (does Laya earn its cost?)", "", base_report.as_markdown(),
            "",
            "## Agent-rule heuristic (no training)", "", rule_report.as_markdown(),
            "",
            "## Limitations",
            "- Human test windows come only from Zenodo (synthetic humans are train/val "
            "only); real humans rarely trip the trigger, so the FPR slice is thin.",
            "- Bot tools are curl-fuzz (train) + gobuster (held-out) only, with disjoint "
            "wordlists; AI agents and ARTEX are the v2 retrain (surfaced to the user).",
        ]
        (REPO / "docs" / "results-v1.md").write_text("\n".join(md))
        print("\nwrote docs/results-v1.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
