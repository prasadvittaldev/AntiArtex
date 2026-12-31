import pytest

from antiartex.logmodel import Request
from antiartex.monitor import DenyFileBlocker, Monitor, is_blockable_ip

T0 = 1_767_200_000.0


def req(i, path="/", status=200, ip="192.0.2.1", gap=1.0, query=""):
    return Request(T0 + i * gap, ip, "GET", path, query, status, 500, None, "Mozilla/5.0")


def const_scorer(score):
    return lambda reqs: {r.client_ip: score for r in reqs}


# --- is_blockable_ip ------------------------------------------------------

def test_private_and_loopback_ips_are_never_blockable():
    for ip in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "::1", "169.254.1.1"):
        assert not is_blockable_ip(ip)


def test_public_ip_is_blockable():
    assert is_blockable_ip("8.8.8.8")


def test_invalid_ip_is_not_blockable():
    assert not is_blockable_ip("not-an-ip")
    assert not is_blockable_ip('1.2.3.4" injected')


def test_ipv6_scope_id_is_not_blockable():
    # ipaddress.ip_address accepts arbitrary text after '%'; that text would be
    # written verbatim into the nginx deny file -> config injection. Reject it.
    assert not is_blockable_ip("2606:4700::1%x;allow all")
    assert not is_blockable_ip("fe80::1%eth0")


def test_explicit_allowlist_entry_is_not_blockable():
    assert not is_blockable_ip("8.8.8.8", allowlist={"8.8.8.8"})


# --- Monitor promotion and mode gating ------------------------------------

def _benign(ip, n=5):
    return [req(i, ip=ip) for i in range(n)]


def test_unsure_client_is_not_blocked():
    blocks, alerts = [], []
    m = Monitor(mode="block-all", scorer=const_scorer(0.5),
                blocker=blocks.append, alerter=alerts.append)
    for r in _benign("8.8.8.8"):
        m.ingest(r)
    m.evaluate()
    assert blocks == []  # watch-band score, no corroboration -> unsure


def test_client_promoted_to_yes_on_later_probe_then_blocked():
    blocks, alerts = [], []
    m = Monitor(mode="block-all", scorer=const_scorer(0.5),
                blocker=blocks.append, alerter=alerts.append)
    for r in _benign("8.8.8.8"):
        m.ingest(r)
    m.evaluate()  # unsure
    assert blocks == []
    m.ingest(req(5, "/.env", 404, ip="8.8.8.8"))  # a probe arrives
    m.evaluate()  # now corroborated -> yes
    assert blocks == ["8.8.8.8"]
    assert any(a["verdict"] == "yes" for a in alerts)


def test_a_client_is_alerted_and_blocked_only_once():
    blocks = []
    m = Monitor(mode="block-all", scorer=const_scorer(0.5), blocker=blocks.append)
    for r in _benign("8.8.8.8"):
        m.ingest(r)
    m.ingest(req(5, "/.env", 404, ip="8.8.8.8"))
    m.evaluate()
    m.ingest(req(6, "/.git/config", 404, ip="8.8.8.8"))
    m.evaluate()
    assert blocks == ["8.8.8.8"]


def test_alert_mode_never_blocks():
    blocks, alerts = [], []
    m = Monitor(mode="alert", scorer=const_scorer(0.99),
                blocker=blocks.append, alerter=alerts.append)
    for r in _benign("8.8.8.8"):
        m.ingest(r)
    m.ingest(req(5, "/.env", 404, ip="8.8.8.8"))
    m.evaluate()
    assert blocks == []
    assert any(a["verdict"] == "yes" for a in alerts)


def test_block_confirmed_mode_blocks_rule_hit_but_not_core_corroborated():
    # A core-corroborated yes (reason core+probe) is NOT blocked in
    # block-confirmed; a standalone rule hit (two probes -> reason probe) is.
    blocks = []
    m = Monitor(mode="block-confirmed", scorer=const_scorer(0.5), blocker=blocks.append)
    for r in _benign("8.8.8.8"):
        m.ingest(r)
    m.ingest(req(5, "/.env", 404, ip="8.8.8.8"))  # one probe -> core+probe
    m.evaluate()
    assert blocks == []
    m.ingest(req(6, "/.git/config", 404, ip="8.8.8.8"))  # second probe -> rule "probe"
    m.evaluate()
    assert blocks == ["8.8.8.8"]


def test_private_client_is_alerted_but_never_blocked():
    blocks, alerts = [], []
    m = Monitor(mode="block-all", scorer=const_scorer(0.5),
                blocker=blocks.append, alerter=alerts.append)
    for r in _benign("10.0.0.9"):
        m.ingest(r)
    m.ingest(req(5, "/.env", 404, ip="10.0.0.9"))
    m.evaluate()
    assert blocks == []
    assert any(a["verdict"] == "yes" for a in alerts)


def test_xff_identity_is_never_blocked():
    # X-Forwarded-For is client-supplied and spoofable: never block on it.
    blocks = []
    m = Monitor(mode="block-all", scorer=const_scorer(0.5), blocker=blocks.append,
                xff=True)
    for r in _benign("8.8.8.8"):
        m.ingest(r)
    m.ingest(req(5, "/.env", 404, ip="8.8.8.8"))
    m.evaluate()
    assert blocks == []


def test_a_raising_blocker_does_not_leave_the_ip_marked_blocked():
    # If the deny-file write fails, the IP must not be recorded as blocked, so a
    # later evaluate (or restart) can retry rather than silently skip it.
    def boom(ip):
        raise PermissionError("deny file not writable")

    m = Monitor(mode="block-all", scorer=const_scorer(0.5), blocker=boom)
    for r in _benign("8.8.8.8"):
        m.ingest(r)
    m.ingest(req(5, "/.env", 404, ip="8.8.8.8"))
    with pytest.raises(PermissionError):
        m.evaluate()
    assert "8.8.8.8" not in m._blocked


def test_deny_file_dedup_survives_a_restart(tmp_path):
    f = tmp_path / "deny.conf"
    DenyFileBlocker(f)("8.8.8.8")
    DenyFileBlocker(f)("8.8.8.8")  # fresh instance, as after a monitor restart
    denies = [ln for ln in f.read_text().splitlines() if ln.startswith("deny ")]
    assert len(denies) == 1 and denies[0].startswith("deny 8.8.8.8;")
