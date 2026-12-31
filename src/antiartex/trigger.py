"""Per-client trigger engine.

Groups requests by client IP and emits a Window of that client's most recent
requests when an error burst or a high request rate fires, or, over a much
longer window for clients that pace themselves, when it has asked for several
distinct probe paths or many distinct missing pages. Identity is the IP
alone (never IP+user-agent): an attacker rotating user agents must stay one
client. A window is sent for judging only when it holds at least
``min_requests``; a client that trips a trigger but stays below that is
emitted by ``flush`` with ``judged=False``.
"""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field

from .logmodel import Request
from .probes import is_probe

__all__ = ["TriggerConfig", "Window", "TriggerEngine"]

_DEFAULT_ASSETS = (
    ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".webp", ".woff", ".woff2", ".ttf", ".eot", ".map",
)


@dataclass
class TriggerConfig:
    error_count: int = 5
    error_window_s: float = 60.0
    rate_count: int = 30
    rate_window_s: float = 60.0
    probe_count: int = 2           # distinct probe paths
    slow_error_count: int = 8      # distinct missing pages, assets ignored
    slow_window_s: float = 3600.0  # for both of the above
    min_requests: int = 10
    max_window: int = 100
    cooldown_s: float = 60.0
    error_statuses: tuple[int, ...] = (401, 403, 404, 429)
    asset_suffixes: tuple[str, ...] = _DEFAULT_ASSETS


@dataclass
class Window:
    client_ip: str
    reason: str
    requests: list[Request]
    judged: bool = True


@dataclass
class _Client:
    recent: deque = field(default_factory=deque)  # all requests, trimmed to max_window
    errors: deque = field(default_factory=deque)  # timestamps of error responses
    pages: deque = field(default_factory=deque)   # timestamps of non-asset requests
    probes: dict = field(default_factory=dict)    # probe request -> last seen
    missing: dict = field(default_factory=dict)   # missing page -> last seen
    tripped: bool = False
    last_emit: float | None = None


def _remember(seen: dict, key, ts: float, window_s: float) -> None:
    """Record key as the newest entry and drop entries older than window_s."""
    seen.pop(key, None)
    seen[key] = ts
    while seen:
        oldest = next(iter(seen))
        if ts - seen[oldest] <= window_s:
            break
        del seen[oldest]


class TriggerEngine:
    def __init__(self, config: TriggerConfig | None = None):
        self.cfg = config or TriggerConfig()
        self._clients: dict[str, _Client] = defaultdict(_Client)

    def _is_asset(self, path: str) -> bool:
        p = path.lower()
        return p.endswith(self.cfg.asset_suffixes)

    def feed(self, req: Request) -> Window | None:
        cfg = self.cfg
        c = self._clients[req.client_ip]

        c.recent.append(req)
        while len(c.recent) > cfg.max_window:
            c.recent.popleft()

        if req.status in cfg.error_statuses:
            c.errors.append(req.ts)
        if not self._is_asset(req.path):
            c.pages.append(req.ts)

        if is_probe(req.path, req.query, req.status):
            _remember(c.probes, (req.path, req.query), req.ts, cfg.slow_window_s)
        if req.status in cfg.error_statuses and not self._is_asset(req.path):
            _remember(c.missing, req.path, req.ts, cfg.slow_window_s)

        while c.errors and req.ts - c.errors[0] > cfg.error_window_s:
            c.errors.popleft()
        while c.pages and req.ts - c.pages[0] > cfg.rate_window_s:
            c.pages.popleft()

        reason = None
        if len(c.errors) >= cfg.error_count:
            reason = "error"
        elif len(c.pages) >= cfg.rate_count:
            reason = "rate"
        elif len(c.probes) >= cfg.probe_count:
            reason = "probe"
        elif len(c.missing) >= cfg.slow_error_count:
            reason = "slow_error"
        if reason is None:
            return None

        c.tripped = True
        if c.last_emit is not None and req.ts - c.last_emit < cfg.cooldown_s:
            return None
        if len(c.recent) < cfg.min_requests:
            return None  # judged later by flush if it never grows

        c.last_emit = req.ts
        c.tripped = False
        c.errors.clear()
        c.pages.clear()
        c.probes.clear()
        c.missing.clear()
        return Window(req.client_ip, reason, list(c.recent), judged=True)

    def flush(self) -> list[Window]:
        """Emit clients that tripped a trigger but never reached min_requests."""
        out = []
        for ip, c in self._clients.items():
            if c.tripped and c.last_emit is None:
                out.append(Window(ip, "error", list(c.recent), judged=False))
        return out
