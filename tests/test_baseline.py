import random

from antiartex.agentrule import reads_like_agent
from antiartex.baseline import predict_proba, train_baseline
from antiartex.logmodel import Request
from antiartex.trigger import Window


def test_baseline_learns_separable():
    rng = random.Random(0)
    X, y = [], []
    for _ in range(200):
        X.append({"frac_4xx": rng.uniform(0.6, 1.0), "unique_path_ratio": rng.uniform(0.7, 1.0)})
        y.append("bot")
        X.append({"frac_4xx": rng.uniform(0.0, 0.3), "unique_path_ratio": rng.uniform(0.0, 0.3)})
        y.append("real_user")
    cut = 300
    model = train_baseline(X[:cut], y[:cut])
    correct = sum(
        (predict_proba(model, x) > 0.5) == (lbl == "bot")
        for x, lbl in zip(X[cut:], y[cut:])
    )
    assert correct / len(X[cut:]) > 0.9


def _w(reqs):
    return Window("5.5.5.5", "error", reqs)


def req(ts, path, status=404, referer=None, ua="curl"):
    return Request(ts=ts, client_ip="5.5.5.5", method="GET", path=path, query="",
                   status=status, bytes=0, referer=referer, user_agent=ua)


def test_agentrule_fires_on_recon_pattern():
    reqs = []
    t = 0.0
    for i in range(12):
        t += 3.0  # a 3s "thinking" pause between each probe
        reqs.append(req(t, f"/endpoint{i}", status=404))
    assert reads_like_agent(_w(reqs)) is True


def test_agentrule_silent_on_browser():
    reqs = [req(0.0, "/", status=200, ua="Firefox")]
    reqs += [req(0.3, "/style.css", status=200, referer="/", ua="Firefox")]
    reqs += [req(0.5, "/app.js", status=200, referer="/", ua="Firefox")]
    reqs += [req(5.0, "/about", status=200, referer="/", ua="Firefox")]
    assert reads_like_agent(_w(reqs)) is False
