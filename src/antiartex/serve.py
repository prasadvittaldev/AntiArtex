"""Local HTTP judge endpoint. POST /judge with a caller that has already
applied the trigger:

    {"requests": [{"method","path","status","ts","user_agent","referer"}, ...]}

returns {"verdict", "bot_probability", "requests_seen"}. Fewer than
min_requests requests returns "unsure" without running the model.
"""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, HTTPServer

from .logmodel import Request
from .summary import summarize
from .trigger import Window

__all__ = ["make_handler", "serve"]


def _to_requests(items: list[dict]) -> list[Request]:
    reqs = []
    for it in items:
        path = it.get("path", "/")
        p, _, q = path.partition("?")
        reqs.append(Request(
            ts=float(it.get("ts", 0.0)), client_ip=it.get("client_ip", ""),
            method=it.get("method", "GET"), path=p, query=q,
            status=int(it.get("status", 0)), bytes=int(it.get("bytes", 0)),
            referer=it.get("referer"), user_agent=it.get("user_agent", ""),
        ))
    return reqs


def make_handler(judge):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):  # keep the test output quiet
            pass

        def _send(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            if self.path != "/judge":
                self._send(404, {"error": "not found"})
                return
            length = int(self.headers.get("Content-Length", 0))
            try:
                payload = json.loads(self.rfile.read(length) or b"{}")
                reqs = _to_requests(payload["requests"])
            except (ValueError, KeyError, TypeError):
                self._send(400, {"error": "bad request"})
                return
            n = len(reqs)
            window = Window(reqs[0].client_ip if reqs else "", "api", reqs)
            verdict, prob = judge.verdict(summarize(window), n_requests=n)
            self._send(200, {"verdict": verdict,
                             "bot_probability": round(prob, 4),
                             "requests_seen": n})

    return Handler


def serve(judge, host: str = "127.0.0.1", port: int = 8008) -> None:
    HTTPServer((host, port), make_handler(judge)).serve_forever()
