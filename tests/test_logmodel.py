from antiartex.logmodel import Request, parse_combined

COMBINED = (
    '203.0.113.5 - - [30/Dec/2026:12:00:01 +0000] '
    '"GET /search?q=books HTTP/1.1" 200 1024 '
    '"http://site.test/home" "Mozilla/5.0 (X11; Linux x86_64) Firefox/132.0"'
)


def test_parses_combined():
    r = parse_combined(COMBINED)
    assert isinstance(r, Request)
    assert r.client_ip == "203.0.113.5"
    assert r.method == "GET"
    assert r.path == "/search"
    assert r.query == "q=books"
    assert r.status == 200
    assert r.bytes == 1024
    assert r.referer == "http://site.test/home"
    assert r.user_agent.startswith("Mozilla/5.0")
    # 2026-12-30 12:00:01 UTC
    assert abs(r.ts - 1798632001.0) < 1.0


def test_referer_dash_is_none():
    line = (
        '203.0.113.5 - - [30/Dec/2026:12:00:01 +0000] '
        '"GET / HTTP/1.1" 404 0 "-" "curl/8.0"'
    )
    assert parse_combined(line).referer is None


def test_ipv6_client_kept_whole():
    line = (
        '2001:db8::dead:beef - - [30/Dec/2026:12:00:01 +0000] '
        '"GET / HTTP/1.1" 200 1 "-" "x"'
    )
    assert parse_combined(line).client_ip == "2001:db8::dead:beef"


def test_xff_uses_first_forwarded_hop():
    # combined + an appended quoted X-Forwarded-For field
    line = (
        '10.0.0.9 - - [30/Dec/2026:12:00:01 +0000] '
        '"GET / HTTP/1.1" 200 1 "-" "x" "198.51.100.7, 10.0.0.9"'
    )
    assert parse_combined(line, xff=True).client_ip == "198.51.100.7"


def test_xff_dash_falls_back_to_host():
    # nginx logs "-" for an absent X-Forwarded-For; it must not become the
    # client address (which would merge every direct client into one bucket).
    line = (
        '10.0.0.9 - - [30/Dec/2026:12:00:01 +0000] '
        '"GET / HTTP/1.1" 200 1 "-" "x" "-"'
    )
    assert parse_combined(line, xff=True).client_ip == "10.0.0.9"


def test_query_never_in_path():
    r = parse_combined(COMBINED)
    assert "?" not in r.path


def test_garbage_returns_none():
    assert parse_combined("") is None
    assert parse_combined("not a log line") is None
    assert parse_combined('1.2.3.4 - - [bad] "GET') is None
