#!/usr/bin/env python3
"""Steps 4-6: does anything catch evasive scanners? CPU only.

1. Trigger recall per group: a run that never triggers reaches no model.
2. Models: GBT on the 23 features, and TF-IDF + logistic regression on the
   summary text with the UA masked, then with paths masked as well.
   Leave-one-group-out: the tested group is never in training.
3. Control: benign lab browsing, never trained on. Flagging it means the model
   learned "lab", not "attack".

Run confound_checks.py first (it builds the cached Zenodo windows).
"""
from __future__ import annotations

import re
from collections import defaultdict

import numpy as np
from confound_checks import LOG, load, row, split, wilson, windows
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline

from antiartex.baseline import train_baseline
from antiartex.judge import fit_cutoffs
from antiartex.logmodel import parse_combined
from antiartex.trigger import Window

TAG = re.compile(r'"((?:ev|et)_([a-z]+)_\d{3})"\s*$')
SEEDS = range(5)


def lab_runs():
    runs = defaultdict(list)
    for line in LOG.read_text().splitlines():
        # 499 = our own client timed out while sqlmap loaded the target
        if (m := TAG.search(line)) and (r := parse_combined(line)) and r.status != 499:
            runs[(m[1][:2] + ":" + m[2], m[1])].append(r)
    return runs


def ua_masked(r):
    return re.sub(r'ua=".*"', "", r["text"])


def paths_masked(r):
    return re.sub(r"(?m)^ (\d{3}) .*$", r"\1", ua_masked(r))


class Gbt:
    name = "GBT"

    def fit(self, rs):
        self.m = train_baseline([r["f"] for r in rs], [r["label"] for r in rs])
        return self

    def score(self, rs):
        return self.m.clf.predict_proba(
            np.array([[r["f"].get(k, 0.0) for k in self.m.keys] for r in rs]))[:, 1]


class Text:
    def __init__(self, name, view):
        self.name, self.view = name, view

    def fit(self, rs):
        self.m = make_pipeline(TfidfVectorizer(token_pattern=r"[^\s]+", ngram_range=(1, 2), min_df=2),
                               LogisticRegression(max_iter=2000, class_weight="balanced"))
        self.m.fit([self.view(r) for r in rs], [r["label"] == "bot" for r in rs])
        return self

    def score(self, rs):
        return self.m.predict_proba([self.view(r) for r in rs])[:, 1]


def main():
    runs = lab_runs()
    trig, last = defaultdict(list), defaultdict(list)
    print("| group | runs | trigger fired | 4xx share |\n|---|---|---|---|")
    groups = sorted({g for g, _ in runs})
    for g in groups:
        fired, err = 0, []
        for (g2, rid), reqs in runs.items():
            if g2 != g:
                continue
            reqs.sort(key=lambda r: r.ts)
            ws = windows(reqs)
            fired += bool(ws)
            trig[g] += [row(w, "bot", "lab", rid, g) for w in ws]
            err.append(np.mean([r.status >= 400 for r in reqs]))
            if len(reqs) >= 10:  # what the judge would see if asked anyway
                last[g].append(row(Window(reqs[0].client_ip, "forced", reqs[-100:]), "bot", "lab", rid, g))
        print(f"| {g} | {len(err)} | {wilson(fired, len(err))} | {np.mean(err):.2f} |")

    base = load()
    attacks = [g for g in groups if g != "ev:benign"]
    models = [Gbt, lambda: Text("text, UA masked", ua_masked),
              lambda: Text("text, UA+paths masked", paths_masked)]
    # table[model][column] -> per-seed rates
    tab = defaultdict(lambda: defaultdict(list))
    for seed in SEEDS:
        s = split(base, seed)
        for mk in models:
            for setup in ("old data only", "+ other evasive groups"):
                for g in attacks:
                    extra = [] if setup == "old data only" else [
                        r for g2 in attacks if g2 != g for r in last[g2]]
                    if setup == "old data only" and g != attacks[0]:
                        pass  # same model for every g; reuse below
                    else:
                        cut = [int(r["client"][-3:]) % 4 == 0 for r in extra]
                        m = mk().fit(s["train"] + [r for r, c in zip(extra, cut) if not c])
                        va = s["val"] + [r for r, c in zip(extra, cut) if c]
                        _, up = fit_cutoffs(m.score(va), [r["label"] for r in va])
                        hum = [r for r in s["test"] if r["label"] != "bot"]
                        hp = m.score(hum) >= up
                        key = (m.name, setup)
                        tab[key]["human/rate FPR"].append(np.mean([p for p, r in zip(hp, hum) if r["reason"] == "rate"]))
                        tab[key]["human/error FPR"].append(np.mean([p for p, r in zip(hp, hum) if r["reason"] == "error"]))
                        tab[key]["benign control flagged"].append(np.mean(m.score(last["ev:benign"]) >= up))
                    if last[g]:
                        tab[key][g].append(np.mean(m.score(last[g]) >= up))
    cols = attacks + ["benign control flagged", "human/rate FPR", "human/error FPR"]
    print("\nShare flagged, mean over seeds. Windows are forced (last 100 requests), trigger ignored.\n")
    print("| model | training | " + " | ".join(cols) + " |\n|" + "---|" * (len(cols) + 2))
    for (name, setup), v in tab.items():
        print(f"| {name} | {setup} | " + " | ".join(f"{np.mean(v[c]):.3f}" if v[c] else "-" for c in cols) + " |")


if __name__ == "__main__":
    main()
