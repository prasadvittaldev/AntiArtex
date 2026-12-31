import pytest

from antiartex.probes import is_exploit_probe, is_probe


@pytest.mark.parametrize("path,query,status", [
    ("/.env", "", 404), ("/.git/config", "", 200), ("/pma/scripts/setup.php", "", 404),
    ("/backup.sql", "", 404), ("/x/../../etc/passwd", "", 400),
    ("/x/%2e%2e/%2e%2e/etc/passwd", "", 400),
    ("/item", "id=1%20UNION%20ALL%20SELECT%20NULL", 200),
    ("/item", "id=1 AND SLEEP(5)", 500), ("/s", "q=<script>alert(1)</script>", 200),
    ("/wp-login.php", "", 404),
])
def test_probes(path, query, status):
    assert is_probe(path, query, status)


@pytest.mark.parametrize("path,query,status", [
    ("/", "", 200), ("/abuot", "", 404), ("/favicon.ico", "", 404),
    ("/wp-login.php", "", 200),            # a WordPress owner logging in
    ("/search", "q=select a union rep", 200), ("/environment", "", 200),
    ("/.well-known/security.txt", "", 404), ("/docs/git/config", "", 200),
    ("/themes/css/fonts/icons.eot", "", 404),
])
def test_not_probes(path, query, status):
    assert not is_probe(path, query, status)


def test_is_exploit_probe_counts_exploit_tier_only():
    # Exploit tier: no site serves these -> safe as a sole corroborator.
    assert is_exploit_probe("/.env", "")
    assert is_exploit_probe("/search", "id=1 union select 1,2")
    # Admin tier is NOT an exploit probe: a logged-in admin hits /wp-login.php
    # and gets a 401, which must not corroborate a watch-band score on its own.
    assert not is_exploit_probe("/wp-login.php", "")
    assert not is_exploit_probe("/admin/", "")
    assert not is_exploit_probe("/", "")
