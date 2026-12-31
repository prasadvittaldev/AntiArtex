from pathlib import Path

import pytest

from antiartex.detect import detect, rule_hits
from antiartex.logmodel import Request
from antiartex.engine import DEFAULT_DIR, score_clients

T0 = 1_767_200_000.0


def req(i, path="/", status=200, ip="192.0.2.1", ua="Mozilla/5.0", gap=1.0, query=""):
    return Request(T0 + i * gap, ip, "GET", path, query, status, 500, None, ua)


def verdicts(reqs, scores=None):
    return {d["client_ip"]: d for d in detect(reqs, scorer=lambda _: scores or {})}


def test_two_probes_in_five_requests_is_yes():
    reqs = [req(0), req(1, "/.env", 404), req(2), req(3, "/.git/config", 404), req(4)]
    d = verdicts(reqs)["192.0.2.1"]
    assert (d["verdict"], d["reason"], d["requests_seen"]) == ("yes", "probe", 5)


def test_two_probes_in_fewer_than_five_requests_is_unsure():
    d = verdicts([req(0, "/.env", 404), req(1, "/.git/config", 404)])["192.0.2.1"]
    assert (d["verdict"], d["reason"]) == ("unsure", "too_few_requests")


def test_fast_scan_is_caught_even_when_early_requests_are_not_enough():
    d = verdicts([req(i, f"/word{i}", 404, gap=0.01) for i in range(8)])["192.0.2.1"]
    assert (d["verdict"], d["reason"]) == ("yes", "missing_pages")


def test_seven_missing_pages_and_repeats_and_assets_are_not_enough():
    reqs = [req(i, f"/word{i % 7}", 404) for i in range(20)]
    reqs += [req(20 + i, f"/i{i}.png", 404) for i in range(20)]
    assert verdicts(reqs)["192.0.2.1"]["verdict"] == "no"


def test_missing_pages_expire_after_an_hour():
    assert rule_hits([req(i, f"/word{i}", 404, gap=600) for i in range(20)]) == {}


def test_clients_are_separate_and_user_agent_does_not_split_them():
    reqs = [req(i, f"/w{i}", 404, ip=f"192.0.2.{i % 2}", ua=f"UA/{i}") for i in range(14)]
    assert {d["verdict"] for d in verdicts(reqs).values()} == {"no"}
    assert verdicts([req(i, f"/w{i}", 404, ua=f"UA/{i}") for i in range(8)])["192.0.2.1"]["verdict"] == "yes"


def test_core_watch_and_low_levels_map_to_unsure_and_no():
    reqs = [req(i) for i in range(5)]
    for score, want in ((0.5, "unsure"), (0.1, "no")):
        d = verdicts(reqs, {"192.0.2.1": score})["192.0.2.1"]
        assert d["verdict"] == want
        assert d["core_score"] == score


def test_core_flag_without_scanning_evidence_is_unsure():
    # A flag-level score alone is not enough: a confused human can score high.
    # Without distinct missing pages to corroborate it, the verdict is unsure.
    reqs = [req(i) for i in range(5)]  # all "/" 200, zero distinct 404s
    for score in (0.96, 0.9579):
        d = verdicts(reqs, {"192.0.2.1": score})["192.0.2.1"]
        assert (d["verdict"], d["reason"]) == ("unsure", "core")


def test_core_flag_corroborated_by_distinct_404s_is_yes():
    # Four distinct missing pages corroborate the flag score -> yes.
    reqs = [req(i, f"/miss{i}", 404) for i in range(4)] + [req(4)]
    d = verdicts(reqs, {"192.0.2.1": 0.96})["192.0.2.1"]
    assert (d["verdict"], d["reason"]) == ("yes", "core+missing")


def test_core_flag_below_corroboration_threshold_is_unsure():
    # Three distinct missing pages are not enough to corroborate the flag score.
    reqs = [req(i, f"/miss{i}", 404) for i in range(3)] + [req(3), req(4)]
    d = verdicts(reqs, {"192.0.2.1": 0.96})["192.0.2.1"]
    assert (d["verdict"], d["reason"]) == ("unsure", "core")


def test_watch_score_with_single_probe_is_promoted_to_yes():
    # Stealth recall: one probe request (below the 2-probe standalone rule) plus
    # an elevated (watch-band) core score -> yes. Humans do not probe.
    reqs = [req(0, "/.env", 404)] + [req(i) for i in range(1, 5)]
    d = verdicts(reqs, {"192.0.2.1": 0.5})["192.0.2.1"]
    assert (d["verdict"], d["reason"]) == ("yes", "core+probe")


def test_watch_score_with_four_missing_pages_is_promoted_to_yes():
    # A watch-band score (below flag) now promotes on 4+ distinct missing pages,
    # not only a flag-band score.
    reqs = [req(i, f"/miss{i}", 404) for i in range(4)] + [req(4)]
    d = verdicts(reqs, {"192.0.2.1": 0.5})["192.0.2.1"]
    assert (d["verdict"], d["reason"]) == ("yes", "core+missing")


def test_watch_score_with_three_missing_and_no_probe_is_unsure():
    # Below both corroboration thresholds: stays unsure (watchlist), not yes.
    reqs = [req(i, f"/miss{i}", 404) for i in range(3)] + [req(3), req(4)]
    d = verdicts(reqs, {"192.0.2.1": 0.5})["192.0.2.1"]
    assert (d["verdict"], d["reason"]) == ("unsure", "core")


def test_single_probe_without_core_elevation_is_not_promoted():
    # Promotion requires the core elevation: a lone probe with a below-watch
    # score is not a yes on its own (the 2-probe standalone rule still governs).
    reqs = [req(0, "/.env", 404)] + [req(i) for i in range(1, 5)]
    d = verdicts(reqs, {"192.0.2.1": 0.1})["192.0.2.1"]
    assert d["verdict"] == "no"


needs_core = pytest.mark.skipif(not (DEFAULT_DIR / "tinybotd").exists(),
                                   reason="run antiartex-core/build.sh")


@needs_core
def test_real_core_scores_late_attack_with_rotating_user_agents():
    paths = ["/"] * 5 + ["/.env", "/.git/config", "/wp-config.php.bak", "/phpmyadmin/", "/backup.sql"]
    reqs = [req(i, p, 404 if i > 4 else 200, ua=f"UA/{i}", gap=3) for i, p in enumerate(paths)]
    reqs += [req(i, "/", ip="odd client, x", gap=3) for i in range(5)]
    scores = score_clients(reqs)
    assert scores["192.0.2.1"] >= 0.9579
    assert set(scores) == {"192.0.2.1", "odd client, x"}


@needs_core
def test_hostile_log_text_cannot_break_the_core_input():
    evil = [req(i, '/a"b\n\0 c\u2028', ua='x" rt=9\n', gap=3) for i in range(5)]
    assert set(score_clients(evil + [req(i, ip="192.0.2.9", gap=3) for i in range(5)])) == {"192.0.2.1", "192.0.2.9"}
