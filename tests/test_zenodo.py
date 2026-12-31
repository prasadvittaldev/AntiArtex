from pathlib import Path

from antiartex.capture.zenodo import (
    import_feature_rows,
    import_sessions,
    label_by_ua,
    label_session,
)

FIX = Path(__file__).parent / "fixtures"


def test_label_by_ua():
    assert label_by_ua("Mozilla/5.0 (compatible; Googlebot/2.1; +http://g/bot.html)") == "bot"
    assert label_by_ua("ICC-Crawler/2.0 (Mozilla-compatible)") == "bot"
    assert label_by_ua("") == "bot"
    assert label_by_ua("Mozilla/5.0 (X11; Linux x86_64) Firefox/132.0") == "real_user"


def test_import_sessions_groups_and_labels():
    sessions = list(import_sessions(FIX / "zenodo_sample.json"))
    # one Googlebot session (2 requests) + one Firefox session (2 requests)
    by_label = {}
    for reqs, label in sessions:
        by_label.setdefault(label, []).append(reqs)
    assert len(by_label["bot"]) == 1
    assert len(by_label["real_user"]) == 1
    bot_reqs = by_label["bot"][0]
    assert len(bot_reqs) == 2
    # hashed URL tails scrubbed to <id>
    assert all("<id>" in r.path or r.path == "/" for r in bot_reqs)
    # host/date not leaked into fields we keep
    assert all(r.client_ip and r.status in range(100, 600) for r in bot_reqs)


def test_import_feature_rows_uses_robot_column():
    rows = list(import_feature_rows(FIX / "zenodo_features_sample.csv"))
    labels = sorted(label for _, label in rows)
    assert labels == ["bot", "real_user"]
    feats, _ = rows[0]
    assert "requests" in feats and feats["requests"] > 0


def test_browser_ua_with_probes_is_not_labelled_human():
    from antiartex.logmodel import Request

    def session(paths):
        return [Request(float(i), "1.1.1.1", "GET", p, "", 404, 0, None, "Mozilla/5.0 Chrome/60")
                for i, p in enumerate(paths)]
    assert label_session(session(["/pma/scripts/setup.php", "/mysql/scripts/setup.php"])) == "unknown"
    assert label_session(session(["/apple-touch-icon.png", "/typo"])) == "real_user"
