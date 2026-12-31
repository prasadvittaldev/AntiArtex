from antiartex.logmodel import Request
from antiartex.summary import features, scrub_path, summarize
from antiartex.trigger import Window


def req(ts, status=404, path="/x", ua="curl/8", method="GET", referer=None):
    return Request(ts=ts, client_ip="9.9.9.9", method=method, path=path, query="",
                   status=status, bytes=0, referer=referer, user_agent=ua)


class WordTok:
    """Deterministic stand-in: one token per whitespace-separated word."""

    def encode(self, s):
        return s.split()


def test_features_basic():
    reqs = [req(0.0, status=200, path="/home", method="GET", referer="http://s/")]
    reqs += [req(1.0 + i, status=404, path=f"/missing{i}") for i in range(9)]
    w = Window("9.9.9.9", "error", reqs)
    f = features(w)
    assert f["requests"] == 10.0
    assert abs(f["frac_4xx"] - 0.9) < 1e-6
    assert abs(f["frac_2xx"] - 0.1) < 1e-6
    assert f["frac_get"] == 1.0
    assert f["ua_count"] == 1.0
    assert abs(f["frac_referer"] - 0.1) < 1e-6


def test_scrub_path():
    assert scrub_path("/user/4f3ab9c8d7e6f5a4/profile") == "/user/<id>/profile"
    assert scrub_path("/p/1234567") == "/p/<id>"
    assert scrub_path("/a/" + "x" * 60) == "/a/<id>"
    assert scrub_path("/about") == "/about"


def test_summary_drops_host_date_ip():
    reqs = [req(float(i), status=404, path=f"/e{i}") for i in range(10)]
    s = summarize(Window("9.9.9.9", "error", reqs))
    assert "9.9.9.9" not in s
    assert "2026" not in s  # no date leaked


def test_summary_trims_paths_to_budget():
    reqs = [req(float(i), status=404, path=f"/missing_path_number_{i}") for i in range(100)]
    w = Window("9.9.9.9", "error", reqs)
    tok = WordTok()
    full = summarize(w, max_tokens=10_000, tokenizer=tok)
    trimmed = summarize(w, max_tokens=45, tokenizer=tok)
    assert len(tok.encode(trimmed)) <= 45
    assert trimmed.count("\n") < full.count("\n")  # fewer path lines


def test_ua_change_after_error_flag():
    reqs = [req(0.0, status=404, path="/e", ua="curl/8")]
    reqs += [req(1.0, status=200, path="/home", ua="Mozilla/5.0")]  # UA change right after a 404
    reqs += [req(2.0 + i, status=404, path=f"/x{i}", ua="Mozilla/5.0") for i in range(8)]
    f = features(Window("9.9.9.9", "error", reqs))
    assert f["ua_change_after_error"] == 1.0
    assert f["ua_count"] == 2.0


def test_probe_and_missing_page_features():
    paths = ["/.env", "/.git/config", "/typo", "/typo", "/icon.png"]
    f = features(Window("9.9.9.9", "probe", [req(float(i), path=p) for i, p in enumerate(paths)]))
    assert f["probe_paths"] == 2.0
    assert f["missing_pages"] == 3.0  # distinct, assets excluded
