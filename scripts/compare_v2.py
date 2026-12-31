#!/usr/bin/env python3
"""Per-run comparison: trigger v2, rules, GBT and the core engine on held-out lab traffic,
with the Zenodo clients as the false-alarm check. CPU only.

Usage: compare_v2.py CORE_DIR   (needs CORE_DIR/bin/tinybotd, a static
build, and CORE_DIR/repo). the core engine runs in a container without network.
"""
from __future__ import annotations

import json
import pickle
import random
import re
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from antiartex.baseline import train_baseline  # noqa: E402
from antiartex.capture.humans import synth_confused  # noqa: E402
from antiartex.capture.zenodo import import_sessions  # noqa: E402
from antiartex.judge import fit_cutoffs  # noqa: E402
from antiartex.logmodel import parse_combined  # noqa: E402
from antiartex.summary import features  # noqa: E402
from antiartex.trigger import TriggerConfig, TriggerEngine, Window  # noqa: E402

LOG = REPO / "lab" / "logs" / "access.log"
ZENODO = REPO / "data" / "zenodo" / "public_v2.json"
CACHE = REPO / "data" / "cache"
TAG = re.compile(r'"((?:(ev|et)_([a-z]+)|(cf|gb))_\d{3})"\s*$')
V1 = TriggerConfig(probe_count=10**9, slow_error_count=10**9)

TRAIN = ("curl default", "ev:spoof", "ev:slow", "ev:blend", "ev:stealth")
TRAIN_BENIGN = ("ev:benign",)
TEST = ("gobuster default", "et:gobuster", "et:ffuf", "et:sqlmap", "ev:blendq", "ev:stealthq", "ev:stealthc")
TEST_BENIGN = ("ev:benignb", "ev:clumsy")


def lab():
    runs = defaultdict(dict)
    for line in LOG.read_text().splitlines():
        m = TAG.search(line)
        r = parse_combined(line) if m else None
        if r is None or r.status == 499:
            continue
        # these "ordinary" pages of the scripted client are install leftovers that
        # the core engine rightly calls sensitive, so they made the benign control unfair
        if m[2] == "ev" and r.path in ("/wp/wp-admin/install.php", "/wp/readme.html"):
            continue
        g = f"{m[2]}:{m[3]}" if m[2] else {"cf": "curl default", "gb": "gobuster default"}[m[4]]
        runs[g].setdefault(m[1], []).append(r)
    for g in runs.values():
        for reqs in g.values():
            reqs.sort(key=lambda r: r.ts)
    return runs


def fire(reqs, cfg=None):
    eng = TriggerEngine(cfg)
    return [w for r in reqs if (w := eng.feed(r))]


def zenodo():
    f = CACHE / "zenodo_v2.pkl"
    if f.exists():
        return pickle.loads(f.read_bytes())
    out = []
    for s, label in import_sessions(ZENODO):
        out.append((s[0].client_ip, label, [w.reason for w in fire(s, V1)],
                    [(w.reason, features(w)) for w in fire(s)]))
    CACHE.mkdir(parents=True, exist_ok=True)
    f.write_bytes(pickle.dumps(out))
    return out


# ---- the core engine --------------------------------------------------------------
def core_score(tb, name, records):
    """records: (ts, client, ua, method, target, status, bytes, referer). Returns client -> max score."""
    d = CACHE / "core_score"
    d.mkdir(parents=True, exist_ok=True)
    log, by_offset, off = d / f"{name}.log", {}, 0
    with open(log, "wb") as f:
        for ts, ident, client, ua, method, target, status, size, ref in sorted(records, key=lambda r: r[0]):
            t = datetime.fromtimestamp(ts, timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
            clean = [x.replace('"', "%22") for x in (target, ref or "-", ua or "-")]
            line = (f'site.test {ident} - - [{t}] "{method} {clean[0]} HTTP/1.1" {status} {size} '
                    f'"{clean[1]}" "{clean[2]}" rt=0.000 urt=-\n').encode()
            by_offset[off] = client
            off += len(line)
            f.write(line)
    (d / "names.txt").write_text("site.test\n")
    p = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "-v", f"{tb}:/tb:ro", "-v", f"{d}:/d", "python:3.12-slim",
         "/tb/bin/tinybotd", "--log", f"/d/{name}.log", "--model", "/tb/repo/model/core-v1-k5.txt",
         "--path-table", "/tb/repo/model/path-table-v2.tsv", "--server-names", "/d/names.txt",
         "--max-sessions", "2000000", "--out", "-"], capture_output=True, text=True, check=True)
    best = {}
    for line in p.stdout.splitlines():
        dec = json.loads(line)
        c = by_offset[dec["offset"]]
        best[c] = max(best.get(c, 0.0), dec["score"])
    return best


def variants(reqs_by_client):
    """stock input; re-scored every 5 requests; and that plus IP-only identity."""
    stock, rolling, ip_only = [], [], []
    ids = {c: f"c{i}" for i, c in enumerate(reqs_by_client)}
    for c, reqs in reqs_by_client.items():
        n = Counter()
        for j, r in enumerate(reqs):
            target = r.path + (f"?{r.query}" if r.query else "")
            rest = (r.method, target, r.status, r.bytes, r.referer)
            stock.append((r.ts, ids[c], c, r.user_agent, *rest))
            rolling.append((r.ts, f"{ids[c]}.{n[r.user_agent] // 5}", c, r.user_agent, *rest))
            n[r.user_agent] += 1
            ip_only.append((r.ts, f"{ids[c]}.{j // 5}", c, "x", *rest))
    return {"stock": stock, "rolling": rolling, "rolling, IP only": ip_only}


def pct(k, n):
    return f"{k}/{n} ({k / n:.0%})" if n else "-"


def main():
    tb = Path(sys.argv[1]).resolve()
    runs = lab()
    groups = TEST + TEST_BENIGN + ("ev:stealth", "ev:benign")
    print("## Trigger: runs that reach a judge\n\n| group | v1 | v2 | v2 reasons |\n|---|---|---|---|")
    for g in groups:
        v = list(runs[g].values())
        new = [fire(r) for r in v]
        print(f"| {g} | {pct(sum(bool(fire(r, V1)) for r in v), len(v))} | {pct(sum(map(bool, new)), len(v))} | "
              f"{dict(Counter(w.reason for ws in new for w in ws))} |")

    zen = zenodo()
    hum = [z for z in zen if z[1] == "real_user"]
    print("\nZenodo labels (sessions):", dict(Counter(z[1] for z in zen)),
          "unknown clients:", len({z[0] for z in zen if z[1] == "unknown"}))
    nh = len({z[0] for z in hum})
    for name, ix in (("v1", 2), ("v2", 3)):
        c = {z[0] for z in hum if z[ix]}
        rs = Counter(r if ix == 2 else r[0] for z in hum for r in z[ix])
        print(f"human clients sent to judge, {name}: {pct(len(c), nh)}  windows {sum(rs.values())} {dict(rs)}")

    # ---- models: train on TRAIN groups + synthetic + half the Zenodo clients
    rng = random.Random(0)
    side = {c: rng.random() for c in sorted({z[0] for z in hum})}
    X, y = [], []

    def add(f, label, times=1):
        X.extend([f] * times)
        y.extend([label] * times)
    for g in TRAIN:
        for r in runs[g].values():
            for w in fire(r):
                add(features(w), "bot")
    forced = lambda r: features(Window("", "forced", r[-100:]))  # noqa: E731
    for g in TRAIN_BENIGN:
        for r in runs[g].values():
            add(forced(r), "real_user")
    for s in synth_confused("lab", n=400, seed=42):
        for w in fire(s):
            add(features(w), "real_user")
    for ip, _, _, ws in hum:
        if side[ip] < 0.5:
            for _, f in ws:
                add(f, "real_user")
    print(f"\ntrain: {dict(Counter(y))}")
    ix = list(range(len(X)))
    rng.shuffle(ix)
    cut = len(ix) // 4
    probes = ("probe_paths", "missing_pages")
    judges = {}
    for name, dropped in (("GBT, old features", probes + ("frac_referer",)), ("GBT, + path features", ("frac_referer",))):
        sub = lambda f: {k: v for k, v in f.items() if k not in dropped}  # noqa: E731,B023
        m = train_baseline([sub(X[i]) for i in ix[cut:]], [y[i] for i in ix[cut:]])

        def score(f, m=m):
            return float(m.clf.predict_proba(np.array([[f.get(k, 0.0) for k in m.keys]]))[0, 1])
        lo, up = fit_cutoffs([score(X[i]) for i in ix[:cut]], [y[i] for i in ix[:cut]])
        up = max(up, 0.5)
        print(name, f"cutoffs {lo:.4f}/{up:.4f}")
        judges[name] = lambda f, s=score, u=up: s(f) >= u
    judges["rule: 2+ probe paths"] = lambda f: f["probe_paths"] >= 2
    judges["rule: 2+ probes or 8+ missing pages"] = lambda f: f["probe_paths"] >= 2 or f["missing_pages"] >= 8

    # ---- one table: share of runs / clients flagged end to end
    rows = {}
    zt = [z for z in hum if side[z[0]] >= 0.5]
    for name, j in judges.items():
        rows["trigger v2 -> " + name] = (
            {g: (sum(any(j(features(w)) for w in fire(r)) for r in runs[g].values()), len(runs[g])) for g in groups},
            (len({z[0] for z in zt if any(j(f) for _, f in z[3])}), len({z[0] for z in zt})))

    print("\nreal scanners (Zenodo 'unknown', all 31 read by hand): trigger v2 fires for",
          len({z[0] for z in zen if z[1] == "unknown" and z[3]}),
          "; with min_requests=5:", len({s[0].client_ip for s, lab_ in import_sessions(ZENODO)
                                          if lab_ == "unknown" and fire(s, TriggerConfig(min_requests=5))}))
    wild = defaultdict(list)
    reqs = {(g, rid): r for g in groups for rid, r in runs[g].items()}
    zreq = defaultdict(list)
    unknown = {z[0] for z in zen if z[1] != "real_user"}
    for s, label in import_sessions(ZENODO):
        ip = s[0].client_ip
        if label == "real_user" and ip not in unknown and side[ip] >= 0.5:
            zreq[ip] += s
        elif label == "unknown":
            wild[ip] += s
    for r in zreq.values():
        r.sort(key=lambda r: r.ts)
    j = judges["rule: 2+ probes or 8+ missing pages"]
    rule_lab = {k for k, r in reqs.items() if any(j(features(w)) for w in fire(r))}
    rule_z = {z[0] for z in zt if any(j(f) for _, f in z[3])}
    for r in wild.values():
        r.sort(key=lambda r: r.ts)
    lv, zv, wv = variants(reqs), variants(zreq), variants(wild)
    for v in lv:
        ls = core_score(tb, "lab", lv[v])
        zs = core_score(tb, "zenodo", zv[v])
        ws = core_score(tb, "wild", wv[v])
        print(f"  the core engine {v} on the {len(wild)} real scanners: flag {sum(x >= .9579 for x in ws.values())}, "
              f"watch {sum(x >= .3754 for x in ws.values())}, scored {len(ws)}")
        rows[f"our rule OR the core engine {v}, flag"] = (
            {g: (sum((g, rid) in rule_lab or ls.get((g, rid), 0) >= .9579 for rid in runs[g]), len(runs[g])) for g in groups},
            (len(rule_z | {c for c, x in zs.items() if x >= .9579}), len(zreq)))
        for level, th in (("flag", 0.9579), ("watch", 0.3754)):
            rows[f"the core engine {v}, {level}"] = (
                {g: (sum(ls.get((g, rid), 0) >= th for rid in runs[g]), len(runs[g])) for g in groups},
                (sum(x >= th for x in zs.values()), len(zreq)))
    print("\n## Runs flagged end to end\n\n| detector | " + " | ".join(groups) + " | Zenodo human clients |\n|" + "---|" * (len(groups) + 2))
    for name, (c, z) in rows.items():
        print(f"| {name} | " + " | ".join(pct(*c[g]) for g in groups) + f" | {z[0]}/{z[1]} ({z[0] / z[1]:.2%}) |")

    # ---- UA rotation: a new browser UA on every request
    rot = {}
    for g in ("gobuster default", "et:ffuf"):
        for rid, r in runs[g].items():
            rot[(g, rid)] = [type(x)(**{**x.__dict__, "user_agent": f"Mozilla/5.0 Chrome/{rng.randint(1, 10**6)}"}) for x in r]
    print(f"\nUA rotated per request, {len(rot)} runs: trigger v2 fires on {sum(bool(fire(r)) for r in rot.values())}")
    for v, recs in variants(rot).items():
        s = core_score(tb, "rot", recs)
        print(f"  the core engine {v}: flag {sum(x >= .9579 for x in s.values())}, watch {sum(x >= .3754 for x in s.values())}")


if __name__ == "__main__":
    main()
