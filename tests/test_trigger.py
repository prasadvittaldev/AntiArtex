from antiartex.logmodel import Request
from antiartex.trigger import TriggerConfig, TriggerEngine, Window


def req(ts, ip="1.1.1.1", status=404, path="/x", ua="curl/8", method="GET"):
    return Request(
        ts=ts, client_ip=ip, method=method, path=path, query="",
        status=status, bytes=0, referer=None, user_agent=ua,
    )


def feed_all(engine, reqs):
    out = []
    for r in reqs:
        w = engine.feed(r)
        if w is not None:
            out.append(w)
    return out


def test_error_trigger_fires_at_threshold():
    eng = TriggerEngine(TriggerConfig())
    # 9 earlier requests so the window has >= 10, then the 5th error within 60s
    reqs = [req(float(i), status=200, path=f"/p{i}") for i in range(6)]
    reqs += [req(10.0 + i, status=404, path=f"/e{i}") for i in range(5)]
    windows = feed_all(eng, reqs)
    assert len(windows) == 1
    w = windows[0]
    assert isinstance(w, Window)
    assert w.reason == "error"
    assert w.client_ip == "1.1.1.1"
    assert len(w.requests) <= 100
    assert w.requests[-1].ts == 14.0  # most recent kept


def test_rate_trigger_ignores_assets():
    eng = TriggerEngine(TriggerConfig())
    assets = [req(float(i) * 0.1, status=200, path=f"/a{i}.css") for i in range(40)]
    assert feed_all(eng, assets) == []

    eng2 = TriggerEngine(TriggerConfig())
    pages = [req(float(i) * 0.1, status=200, path=f"/page{i}") for i in range(30)]
    windows = feed_all(eng2, pages)
    assert len(windows) == 1
    assert windows[0].reason == "rate"


def test_min_requests_marks_not_judged():
    eng = TriggerEngine(TriggerConfig())
    # 6 errors: trips the error count but below min_requests (10)
    assert feed_all(eng, [req(float(i), status=404) for i in range(6)]) == []
    leftover = eng.flush()
    assert len(leftover) == 1
    assert leftover[0].judged is False


def test_cooldown_suppresses_second_trigger():
    eng = TriggerEngine(TriggerConfig())
    base = [req(float(i), status=200, path=f"/p{i}") for i in range(6)]
    first_errors = [req(10.0 + i, status=404, path=f"/e{i}") for i in range(5)]
    more_errors = [req(20.0 + i, status=404, path=f"/f{i}") for i in range(5)]
    windows = feed_all(eng, base + first_errors + more_errors)
    assert len(windows) == 1  # second burst is inside the 60s cooldown


def test_two_ips_independent():
    eng = TriggerEngine(TriggerConfig())
    reqs = []
    for i in range(6):
        reqs.append(req(float(i), ip="2.2.2.2", status=200, path=f"/p{i}"))
        reqs.append(req(float(i), ip="3.3.3.3", status=200, path=f"/p{i}"))
    for i in range(5):
        reqs.append(req(10.0 + i, ip="2.2.2.2", status=404, path=f"/e{i}"))
        reqs.append(req(10.0 + i, ip="3.3.3.3", status=404, path=f"/e{i}"))
    windows = feed_all(eng, reqs)
    assert {w.client_ip for w in windows} == {"2.2.2.2", "3.3.3.3"}


def test_probe_trigger_fires_without_an_error_burst():
    # browsing with a rare probe every ~2 minutes: never 5 errors in 60 s
    reqs = [req(i * 20.0, status=200, path=f"/p{i}") for i in range(30)]
    reqs[8] = req(160.0, status=404, path="/.env")
    reqs[15] = req(300.0, status=404, path="/.git/config")
    windows = feed_all(TriggerEngine(), reqs)
    assert [w.reason for w in windows] == ["probe"]
    assert windows[0].requests[-1].path == "/.git/config"


def test_repeating_one_probe_path_does_not_fire():
    reqs = [req(i * 20.0, status=404 if i % 5 == 0 else 200,
                path="/wp-login.php" if i % 5 == 0 else f"/p{i}") for i in range(30)]
    assert feed_all(TriggerEngine(), reqs) == []


def test_slow_error_trigger_counts_distinct_missing_pages():
    # one distinct missing page every 60 s among normal pages
    reqs = []
    for i in range(12):
        reqs.append(req(i * 60.0, status=200, path=f"/p{i}"))
        reqs.append(req(i * 60.0 + 30, status=404, path=f"/missing{i}"))
    windows = feed_all(TriggerEngine(), reqs)
    assert [w.reason for w in windows] == ["slow_error"]


def test_slow_error_trigger_ignores_assets_and_repeats():
    reqs = []
    for i in range(20):
        reqs.append(req(i * 60.0, status=404, path=f"/icon{i}.png"))
        reqs.append(req(i * 60.0 + 30, status=404, path="/one-broken-link"))
    assert feed_all(TriggerEngine(), reqs) == []
