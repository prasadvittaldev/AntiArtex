"""Live monitor: tail an nginx access log, judge each client as lines arrive,
and (optionally) block.

The combined detector (:mod:`antiartex.detect`) is a batch judge, so the monitor
keeps a rolling per-client buffer of recent requests and re-judges on each
evaluate. A client judged ``unsure`` is **promoted** to ``yes`` the moment later
evidence (a probe, rising distinct-404 count) corroborates it -- re-judging the
buffer is what makes promotion fall out for free.

Protection mode is the operator's to choose:

- ``alert``           -- judge and alert only; never block (default).
- ``block-confirmed`` -- block only standalone rule hits (reason ``probe`` or
                         ``missing_pages``), never a core-corroborated yes.
- ``block-all``       -- block any ``yes``.

Blocking is deliberately conservative, because one shared IP can carry many real
users and the detector has known false positives:

- loopback, private, link-local, multicast and reserved addresses are never
  blocked, nor is anything on the operator's allowlist;
- a malformed address (hostile log text) is never blocked;
- when the client identity comes from ``X-Forwarded-For`` (``--xff``) it is
  client-supplied and spoofable, so blocking is refused entirely; to block
  behind a proxy, configure nginx ``realip`` so ``$remote_addr`` is the true
  client and run without ``--xff``.

A deny file is written for nginx to ``include``; nginx must be reloaded for a
new ``deny`` line to take effect. The monitor never reloads nginx itself.
"""
from __future__ import annotations

import ipaddress
import json
import sys
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Callable, Iterable, Iterator

from .detect import detect
from .logmodel import Request, parse_combined
from .engine import score_clients
from .trigger import TriggerConfig

__all__ = ["Monitor", "is_blockable_ip", "DenyFileBlocker", "follow", "run_monitor"]

MODES = ("alert", "block-confirmed", "block-all")
_RULE_HIT_REASONS = ("probe", "missing_pages")


def is_blockable_ip(ip: str, allowlist: Iterable[str] = ()) -> bool:
    """True only for a public, well-formed, bare address not on the allowlist."""
    # ipaddress accepts a scope id after '%' and keeps arbitrary text there; that
    # text would be written into the nginx deny file verbatim (config injection),
    # so a scoped address is never blockable.
    if "%" in ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if ip in set(allowlist):
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_link_local
                or addr.is_multicast or addr.is_reserved or addr.is_unspecified)


class DenyFileBlocker:
    """Append ``deny <ip>;`` lines to a file nginx includes, de-duplicated. Only
    a valid, bare IP is ever written (never raw, possibly-hostile text)."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._seen: set[str] = set()
        if self.path.exists():
            for line in self.path.read_text().splitlines():
                parts = line.split()  # "deny <ip>;  # antiartex <stamp>"
                if len(parts) >= 2 and parts[0] == "deny":
                    self._seen.add(parts[1].rstrip(";"))

    def __call__(self, ip: str) -> None:
        try:
            canonical = str(ipaddress.ip_address(ip))  # reject/normalise
        except ValueError:
            return
        if "%" in ip or canonical in self._seen:
            return
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        with open(self.path, "a") as f:  # may raise; caller handles
            f.write(f"deny {canonical};  # antiartex {stamp}\n")
        self._seen.add(canonical)


class Monitor:
    def __init__(self, mode: str = "alert",
                 scorer: Callable[[list[Request]], dict[str, float]] = score_clients,
                 blocker: Callable[[str], None] | None = None,
                 alerter: Callable[[dict], None] | None = None,
                 allowlist: Iterable[str] = (), xff: bool = False,
                 config: TriggerConfig | None = None,
                 window_s: float = 3600.0, max_per_client: int = 500,
                 max_clients: int = 50_000):
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}, got {mode!r}")
        self.mode = mode
        self.scorer = scorer
        self.blocker = blocker
        self.alerter = alerter
        self.allowlist = set(allowlist)
        self.xff = xff
        self.cfg = config or TriggerConfig()
        self.window_s = window_s
        self.max_per_client = max_per_client
        self.max_clients = max_clients
        self._buffers: dict[str, deque] = defaultdict(deque)
        self._dirty: set[str] = set()      # clients with new requests since evaluate
        self._latest_ts = 0.0              # newest request timestamp seen
        self._alerted: set[str] = set()    # clients already alerted as yes
        self._blocked: set[str] = set()

    def ingest(self, req: Request) -> None:
        buf = self._buffers[req.client_ip]
        buf.append(req)
        self._dirty.add(req.client_ip)
        self._latest_ts = max(self._latest_ts, req.ts)
        self._trim(buf, req.ts)

    def _trim(self, buf: deque, now: float) -> None:
        horizon = now - self.window_s
        while buf and buf[0].ts < horizon:
            buf.popleft()
        while len(buf) > self.max_per_client:
            buf.popleft()

    def _evict_idle(self) -> None:
        """Drop buffers with no request inside the window, bounding memory to
        active clients. Trimming otherwise only happens on a client's own next
        request, so an idle client would live forever."""
        horizon = self._latest_ts - self.window_s
        stale = [ip for ip, buf in self._buffers.items() if not buf or buf[-1].ts < horizon]
        for ip in stale:
            del self._buffers[ip]
        if len(self._buffers) > self.max_clients:  # hard cap: drop least-recent
            for ip in sorted(self._buffers, key=lambda i: self._buffers[i][-1].ts
                             )[:len(self._buffers) - self.max_clients]:
                del self._buffers[ip]

    def evaluate(self) -> list[dict]:
        """Re-judge only clients with new requests since the last evaluate; act
        on any newly judged yes. A client with no new requests cannot change
        verdict, so it is skipped -- this keeps per-evaluate scoring cost
        proportional to active clients, not to every IP ever seen."""
        dirty = {ip for ip in self._dirty if ip in self._buffers}
        self._dirty.clear()
        reqs = [r for ip in dirty for r in self._buffers[ip]]
        if reqs:
            scores = self.scorer(reqs)
            fresh = []
            for v in detect(reqs, scorer=lambda _: scores):
                if v["verdict"] != "yes":
                    continue
                ip = v["client_ip"]
                if ip not in self._alerted:
                    self._alerted.add(ip)
                    fresh.append(v)
                    self._alert(v)
                # Re-checked every evaluate until it fires: a client alerted as
                # core+probe may later become a standalone rule hit that
                # block-confirmed mode acts on.
                if ip not in self._blocked and self._should_block(v):
                    self._block(ip)
        else:
            fresh = []
        self._evict_idle()
        return fresh

    def _should_block(self, v: dict) -> bool:
        if self.mode == "alert":
            return False
        # An X-Forwarded-For identity is client-supplied and spoofable, so
        # blocking on it could let anyone get a third party banned. Blocking
        # requires a real peer address: configure nginx realip and drop --xff.
        if self.xff:
            return False
        if self.mode == "block-confirmed" and v["reason"] not in _RULE_HIT_REASONS:
            return False
        return is_blockable_ip(v["client_ip"], self.allowlist)

    def _alert(self, v: dict) -> None:
        (self.alerter or _default_alert)(v)

    def _block(self, ip: str) -> None:
        if ip in self._blocked:
            return
        if self.blocker is not None:
            self.blocker(ip)  # may raise; only mark blocked once it succeeds, so
        self._blocked.add(ip)  # a failed write can be retried, not silently lost


def _default_alert(v: dict) -> None:
    print(json.dumps({"ts": time.time(), **v}), flush=True)


def follow(path: str | Path, from_start: bool = False,
           poll_s: float = 0.5) -> Iterator[str | None]:
    """Lines from a growing file, like ``tail -F`` (survives rotation). Yields
    ``None`` once per poll when idle, so a consumer can flush on a quiet log."""
    p = Path(path)
    f = open(p, errors="replace")  # match cli detect; never die on a bad byte
    try:
        if not from_start:
            f.seek(0, 2)
        inode = p.stat().st_ino
        while True:
            line = f.readline()
            if line:
                yield line
                continue
            yield None
            time.sleep(poll_s)
            try:
                st = p.stat()
                if st.st_ino != inode or st.st_size < f.tell():  # rotated or truncated
                    f.close()
                    f = open(p, errors="replace")
                    inode = st.st_ino
            except FileNotFoundError:
                pass
    finally:
        f.close()


def run_monitor(log_path: str | Path, mode: str = "alert", *, xff: bool = False,
                allowlist: Iterable[str] = (), block_file: str | Path | None = None,
                from_start: bool = False, eval_every: int = 20,
                flush_s: float = 2.0) -> None:
    """Tail ``log_path`` and judge live. Evaluates after ``eval_every`` new lines
    or when traffic pauses for ``flush_s`` seconds, whichever comes first. Blocks
    only when a block mode and a block file are both given, and never on an
    ``--xff`` identity. Runs until interrupted."""
    blocker = None
    if mode != "alert":
        if block_file is None:
            print("antiartex: a block mode needs --block-file; running alert-only",
                  file=sys.stderr)
            mode = "alert"
        elif xff:
            print("antiartex: refusing to block on a spoofable X-Forwarded-For "
                  "identity; configure nginx realip and drop --xff", file=sys.stderr)
        else:
            blocker = DenyFileBlocker(block_file)
            _check_writable(block_file)
    mon = Monitor(mode=mode, blocker=blocker, allowlist=allowlist, xff=xff)
    since = 0
    last_eval = time.monotonic()
    for line in follow(log_path, from_start=from_start):
        if line is not None:
            r = parse_combined(line, xff=xff)
            if r is not None:
                mon.ingest(r)
                since += 1
        now = time.monotonic()
        if since and (since >= eval_every or now - last_eval >= flush_s):
            try:
                mon.evaluate()
            except Exception as e:  # an engine failure or a deny-file write error
                print(f"antiartex: evaluate failed, continuing: {e}", file=sys.stderr)
            since = 0
            last_eval = now


def _check_writable(block_file: str | Path) -> None:
    """Warn loudly at startup if the deny file can't be written, rather than
    discovering it only when the first block fails."""
    bf = Path(block_file)
    try:
        with open(bf, "a"):
            pass
    except OSError as e:
        print(f"antiartex: WARNING deny file not writable ({e}); blocks will be "
              f"logged but not written. Run as a user that can write {bf}.",
              file=sys.stderr)
