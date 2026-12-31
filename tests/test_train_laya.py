"""GPU smoke: a tiny fine-tune loads back and predicts. Marked `gpu` because
it downloads the base checkpoint and trains on the RTX card."""
import json
import random

import pytest

from antiartex.dataset import INSTRUCTIONS

pytestmark = pytest.mark.gpu


def _bot_summary(rng):
    paths = "\n".join(f" 404 /{rng.choice('abcdef')}{i}" for i in range(8))
    return (f"requests=40 span=3s gaps median=0.1s std=0.0s longest_pause=0s bursts=1\n"
            f"status 404=38 200=2\nmethods GET=40\nassets=0% referer=0% "
            f"unique_paths=0.95 max_repeat=1 depth_mean=1.0\n"
            f"user_agents=1 ua_changed_after_error=no api_docs_no_assets=no "
            f"madeup_before_404=yes\nua=\"ffuf\"\npaths:\n{paths}")


def _human_summary(rng):
    return ("requests=12 span=40s gaps median=3.0s std=2.0s longest_pause=12s bursts=5\n"
            "status 200=9 404=3\nmethods GET=12\nassets=40% referer=80% "
            "unique_paths=0.8 max_repeat=1 depth_mean=1.5\n"
            "user_agents=1 ua_changed_after_error=no api_docs_no_assets=no "
            "madeup_before_404=no\nua=\"Firefox/132.0\"\npaths:\n 200 /home\n 404 /typo")


def _row(state, label):
    return {"state": state,
            "questions": {"is_bot": {"type": "choice", "instructions": INSTRUCTIONS,
                                     "criteria": {"real_user": "human", "bot": "automated"}}},
            "expected": {"is_bot": label}}


def test_finetune_smoke(tmp_path):
    from antiartex.train_laya import finetune_judge
    import laya

    rng = random.Random(0)
    rows = []
    for _ in range(30):
        rows.append(_row(_bot_summary(rng), "bot"))
        rows.append(_row(_human_summary(rng), "real_user"))
    data = tmp_path / "train.jsonl"
    data.write_text("\n".join(json.dumps(r) for r in rows))

    out = tmp_path / "model"
    finetune_judge(data, out)

    agent = laya.load(str(out))
    res = agent.predict(_bot_summary(rng),
                        {"is_bot": {"type": "choice", "instructions": INSTRUCTIONS,
                                    "criteria": {"real_user": "human", "bot": "automated"}}})
    assert res["answers"]["is_bot"]["choice"] in ("bot", "real_user")
