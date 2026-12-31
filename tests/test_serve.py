import json
import threading
import urllib.request
from http.server import HTTPServer

from antiartex.judge import Judge
from antiartex.serve import make_handler


def _post(port, payload):
    data = json.dumps(payload).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{port}/judge", data=data,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read())


def _serve(judge):
    httpd = HTTPServer(("127.0.0.1", 0), make_handler(judge))
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.handle_request)  # one request
    t.start()
    return httpd, port, t


def _reqs(n, status=404):
    return [{"method": "GET", "path": f"/p{i}", "status": status, "ts": float(i),
             "user_agent": "curl", "referer": None} for i in range(n)]


def test_judge_endpoint_returns_verdict():
    judge = Judge(prob_fn=lambda s: 0.97, lower=0.2, upper=0.8)
    httpd, port, t = _serve(judge)
    try:
        out = _post(port, {"requests": _reqs(12)})
    finally:
        t.join()
        httpd.server_close()
    assert out["verdict"] == "yes"
    assert out["requests_seen"] == 12
    assert 0.0 <= out["bot_probability"] <= 1.0


def test_short_window_unsure():
    def boom(_):
        raise AssertionError("model must not run for a short window")

    judge = Judge(prob_fn=boom, lower=0.2, upper=0.8, min_requests=10)
    httpd, port, t = _serve(judge)
    try:
        out = _post(port, {"requests": _reqs(3)})
    finally:
        t.join()
        httpd.server_close()
    assert out["verdict"] == "unsure"
