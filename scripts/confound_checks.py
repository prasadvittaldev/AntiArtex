#!/usr/bin/env python3
"""Is the GBT separating bot from human, or lab from Zenodo? CPU only.

Run: uv run python scripts/confound_checks.py [--rebuild]
"""
from __future__ import annotations

import pickle
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from antiartex.baseline import predict_proba, train_baseline  # noqa: E402
from antiartex.capture.classic import filter_run_id  # noqa: E402
from antiartex.capture.humans import synth_confused  # noqa: E402
from antiartex.capture.zenodo import import_sessions  # noqa: E402
from antiartex.judge import fit_cutoffs  # noqa: E402
from antiartex.summary import features, summarize  # noqa: E402
from antiartex.trigger import TriggerEngine  # noqa: E402

LOG = REPO / "lab" / "logs" / "access.log"
ZENODO = REPO / "data" / "zenodo" / "public_v2.json"
CACHE = REPO / "data" / "cache" / "windows.pkl"
SEEDS = range(10)


def windows(reqs):
    eng = TriggerEngine()
    return [w for r in reqs if (w := eng.feed(r))]


def row(w, label, source, client, tool=None):
    return {"f": features(w), "text": summarize(w), "label": label, "source": source,
            "client": client, "tool": tool, "reason": w.reason,
            "ua": w.requests[-1].user_agent}


def build():
    rows = []
    for d, tool in (("runs/cf_*.txt", "curlfuzz"), ("gb/gb_*.txt", "gobuster")):
        for p in sorted((REPO / "captures").glob(d)):
            rows += [row(w, "bot", "lab", p.stem, tool)
                     for w in windows(filter_run_id(LOG, p.stem))]
    for i, s in enumerate(synth_confused("lab", n=400, seed=42)):
        rows += [row(w, "real_user", "synth", f"synth{i}") for w in windows(s)]
    n = 0
    for s, label in import_sessions(ZENODO):
        n += 1
        rows += [row(w, label, "zenodo", s[0].client_ip,
                     "crawler" if label == "bot" else None) for w in windows(s)]
    print(f"zenodo sessions scanned: {n}")
    return rows


def load():
    if CACHE.exists() and "--rebuild" not in sys.argv:
        return pickle.loads(CACHE.read_bytes())
    rows = build()
    CACHE.parent.mkdir(parents=True, exist_ok=True)
    CACHE.write_bytes(pickle.dumps(rows))
    return rows


def split(rows, seed):
    """By client. gobuster is test only; synthetic humans are never test."""
    rng = random.Random(seed)
    side, out = {}, defaultdict(list)
    for r in rows:
        k = (r["source"], r["client"])
        if k not in side:
            u = rng.random()
            if r["tool"] == "gobuster":
                side[k] = "test"
            elif r["source"] == "synth":
                side[k] = "val" if u < 0.25 else "train"
            else:
                side[k] = "train" if u < 0.5 else "val" if u < 0.7 else "test"
        out[side[k]].append(r)
    return out


def wilson(k, n, z=1.96):
    if not n:
        return "n=0"
    p, d = k / n, 1 + z * z / n
    c, h = (p + z * z / (2 * n)) / d, z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** .5) / d
    return f"{p:.3f} [{max(0, c - h):.3f}, {min(1, c + h):.3f}] n={n}"


SLICES = {
    "gobuster": lambda r: r["tool"] == "gobuster",
    "curlfuzz": lambda r: r["tool"] == "curlfuzz",
    "crawler": lambda r: r["tool"] == "crawler",
    "human/rate": lambda r: r["label"] != "bot" and r["reason"] == "rate",
    "human/error": lambda r: r["label"] != "bot" and r["reason"] == "error",
}


def drop(f, keys):
    return {k: v for k, v in f.items() if k not in keys}


def run(rows, seed, dropped=(), keep_train=lambda r: True, edit=None):
    s = split(rows, seed)
    tr = [r for r in s["train"] if keep_train(r)]
    va = [r for r in s["val"] if keep_train(r)]
    m = train_baseline([drop(r["f"], dropped) for r in tr], [r["label"] for r in tr])

    def score(rs):
        if not rs:
            return np.array([])
        X = np.array([[r["f"].get(k, 0.0) for k in m.keys] for r in rs])
        return m.clf.predict_proba(X)[:, 1]

    lo, up = fit_cutoffs(score(va), [r["label"] for r in va])
    te = s["test"]
    if edit:
        te = [{**r, "f": {**r["f"], **edit}} if r["label"] == "bot" else r for r in te]
    p = score(te)
    res = {}
    for name, sel in SLICES.items():
        q = np.array([x for x, r in zip(p, te) if sel(r)])
        res[name] = (int((q >= up).sum()), int(((q > lo) & (q < up)).sum()), len(q))
    flagged = {r["client"] for x, r in zip(p, te) if r["label"] != "bot" and x >= up}
    clients = {r["client"] for r in te if r["label"] != "bot"}
    res["human clients"] = (len(flagged), 0, len(clients))
    return res, (lo, up)


def report(name, rows, **kw):
    all_res = [run(rows, s, **kw) for s in SEEDS]
    print(f"\n### {name}\ncutoffs seed0: {all_res[0][1][0]:.4f}/{all_res[0][1][1]:.4f}")
    print("| slice | flagged seed 0 (95% CI) | median [min, max] over seeds | unsure |\n|---|---|---|---|")
    for sl in all_res[0][0]:
        rate = [r[sl][0] / max(1, r[sl][2]) for r, _ in all_res]
        uns = np.median([r[sl][1] / max(1, r[sl][2]) for r, _ in all_res])
        k, _, n = all_res[0][0][sl]
        print(f"| {sl} | {wilson(k, n)} | {np.median(rate):.3f} [{min(rate):.3f}, {max(rate):.3f}] | {uns:.3f} |")


def main():
    rows = load()
    print("windows:", dict(Counter((r["source"], r["label"], r["reason"]) for r in rows)))
    print("clients:", dict(Counter((s, l) for s, l, _ in {(r["source"], r["label"], r["client"]) for r in rows})))
    for grp, sel in SLICES.items():
        g = [r["f"] for r in rows if sel(r)]
        print(f"median {grp:12s}", {k: round(float(np.median([f[k] for f in g])), 2) for k in
              ("requests", "duration", "gap_median", "frac_referer", "frac_4xx", "frac_asset", "unique_path_ratio")})

    src = ("requests", "duration")
    report("GBT, all features", rows)
    report("no referer", rows, dropped=("frac_referer",))
    report("no referer/requests/duration", rows, dropped=("frac_referer",) + src)
    report("bots spoof referer (0.98), all features", rows, edit={"frac_referer": 0.98})

    print("\n### rules (no training), all rows")
    rules = {"no referer & 4xx>=0.5": lambda f: f["frac_referer"] == 0 and f["frac_4xx"] >= .5,
             "4xx>=0.5": lambda f: f["frac_4xx"] >= .5,
             "referer<0.1": lambda f: f["frac_referer"] < .1}
    for name, rule in rules.items():
        print(f"- {name}: " + "; ".join(
            f"{sl} {wilson(sum(rule(r['f']) for r in rows if sel(r)), sum(map(sel, rows)))}"
            for sl, sel in SLICES.items()))


if __name__ == "__main__":
    main()
