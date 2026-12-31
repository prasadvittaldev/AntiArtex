from pathlib import Path

from antiartex.capture.classic import (
    filter_run_id,
    label_for,
    load_tools,
)

FIXTURE = Path(__file__).parent / "fixtures" / "mixed_runs.log"


def test_tools_yaml_valid():
    tools = load_tools()
    names = {t.name for t in tools}
    # the classic families the design names
    for expected in ("ffuf", "gobuster", "nikto", "sqlmap", "hydra", "nuclei"):
        assert expected in names, expected
    for t in tools:
        assert t.image
        joined = " ".join(t.cmd)
        assert "{target}" in joined or "{target_host}" in joined
        assert len(t.speeds) >= 2
        assert t.user_agents


def test_run_id_tagging():
    reqs = filter_run_id(FIXTURE, "RUN42")
    assert len(reqs) == 2
    assert all(r.run_id == "RUN42" for r in reqs)
    assert {r.path for r in reqs} == {"/.env", "/.git/config"}


def test_label_for_is_bot():
    assert label_for("RUN42") == "bot"
