"""The AntiArtex command line.

Usage: antiartex detect  <logfile> [--xff] [--all]
       antiartex monitor <logfile> [--mode alert|block-confirmed|block-all]
                                    [--xff] [--allow IP]
                                    [--block-file PATH] [--from-start]
       antiartex install [--apply] [--access-log PATH] [--block-file PATH]
       antiartex replay  <logfile> [--xff] --model DIR
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Iterator

from .logmodel import parse_combined
from .summary import summarize
from .trigger import TriggerConfig, TriggerEngine


def replay(log_path, judge, xff: bool = False,
           config: TriggerConfig | None = None) -> Iterator[dict]:
    eng = TriggerEngine(config)
    windows = []
    with open(log_path) as f:
        for line in f:
            r = parse_combined(line, xff=xff)
            if r is None:
                continue
            w = eng.feed(r)
            if w is not None:
                windows.append(w)
    windows.extend(eng.flush())

    for w in windows:
        if not w.judged:
            yield {"verdict": "unsure", "bot_probability": 0.5,
                   "requests_seen": len(w.requests), "client_ip": w.client_ip,
                   "reason": "too_few_requests"}
            continue
        verdict, prob = judge.verdict(summarize(w), n_requests=len(w.requests))
        yield {"verdict": verdict, "bot_probability": round(prob, 4),
               "requests_seen": len(w.requests), "client_ip": w.client_ip,
               "reason": w.reason}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="antiartex")
    sub = p.add_subparsers(dest="cmd", required=True)
    rp = sub.add_parser("replay", help="replay an access log and print verdicts")
    rp.add_argument("logfile")
    rp.add_argument("--xff", action="store_true", help="group on X-Forwarded-For client")
    rp.add_argument("--model", required=True, help="fine-tuned Laya checkpoint directory")
    rp.add_argument("--lower", type=float, default=0.2)
    rp.add_argument("--upper", type=float, default=0.8)
    dp = sub.add_parser("detect", help="judge every client with our rule and the core engine")
    dp.add_argument("logfile")
    dp.add_argument("--xff", action="store_true", help="group on X-Forwarded-For client")
    dp.add_argument("--all", action="store_true", help="also print clients judged no")

    mp = sub.add_parser("monitor", help="tail an access log and judge clients live")
    mp.add_argument("logfile")
    mp.add_argument("--mode", choices=("alert", "block-confirmed", "block-all"),
                    default="alert", help="protection mode (default: alert)")
    mp.add_argument("--xff", action="store_true",
                    help="group on X-Forwarded-For client (identity only; never blocked)")
    mp.add_argument("--allow", action="append", default=[], metavar="IP",
                    help="never block this IP (repeatable)")
    mp.add_argument("--block-file", help="nginx deny-include file to append blocked IPs to")
    mp.add_argument("--from-start", action="store_true", help="read the whole log, not just new lines")
    mp.add_argument("--eval-every", type=int, default=20, help="judge after this many new lines")

    ip = sub.add_parser("install", help="check nginx and print one-command setup steps")
    ip.add_argument("--apply", action="store_true", help="perform the safe, reversible steps")
    ip.add_argument("--access-log", help="path to the nginx access log (otherwise auto-detect)")
    ip.add_argument("--block-file", default="/etc/nginx/antiartex-deny.conf",
                    help="deny-include file to create")
    args = p.parse_args(argv)

    if args.cmd == "detect":
        from .detect import detect

        with open(args.logfile, errors="replace") as f:
            reqs = [r for line in f if (r := parse_combined(line, xff=args.xff)) is not None]
        for v in detect(reqs):
            if args.all or v["verdict"] != "no":
                print(json.dumps(v))
        return 0

    if args.cmd == "monitor":
        from .monitor import run_monitor

        run_monitor(args.logfile, mode=args.mode, xff=args.xff,
                    allowlist=args.allow, block_file=args.block_file,
                    from_start=args.from_start, eval_every=args.eval_every)
        return 0

    if args.cmd == "install":
        from .install import install

        return install(apply=args.apply, access_log=args.access_log,
                       block_file=args.block_file)

    from .judge import Judge

    judge = Judge.from_checkpoint(args.model, args.lower, args.upper)
    for verdict in replay(Path(args.logfile), judge, xff=args.xff):
        print(json.dumps(verdict))
    return 0


if __name__ == "__main__":
    sys.exit(main())
