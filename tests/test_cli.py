from pathlib import Path

from antiartex.cli import replay
from antiartex.judge import Judge

FIX = Path(__file__).parent / "fixtures" / "replay_client.log"


def test_cli_replay_emits_verdict():
    judge = Judge(prob_fn=lambda s: 0.95, lower=0.2, upper=0.8)
    results = list(replay(FIX, judge))
    assert len(results) == 1
    r = results[0]
    assert r["verdict"] == "yes"
    assert r["client_ip"] == "203.0.113.50"
    assert r["requests_seen"] == 10
    assert 0.0 <= r["bot_probability"] <= 1.0
