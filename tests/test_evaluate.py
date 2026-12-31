from antiartex.evaluate import EvalItem, Report, evaluate


def items():
    out = []
    # held-out bot tool nikto: 9/10 caught
    out += [EvalItem("bot", "yes", 0.95, tool="nikto", source="lab", latency_s=0.05) for _ in range(9)]
    out += [EvalItem("bot", "unsure", 0.5, tool="nikto", source="lab", latency_s=0.05)]
    # held-out bot tool gobuster: 10/10 caught
    out += [EvalItem("bot", "yes", 0.98, tool="gobuster", source="lab", latency_s=0.05) for _ in range(10)]
    # 100 zenodo humans: 1 false positive
    out += [EvalItem("real_user", "no", 0.02, source="zenodo", latency_s=0.05) for _ in range(99)]
    out += [EvalItem("real_user", "yes", 0.9, source="zenodo", latency_s=0.05)]
    return out


def test_report_math():
    rep = evaluate(items())
    assert abs(rep.bot_recall["nikto"] - 0.9) < 1e-9
    assert abs(rep.bot_recall["gobuster"] - 1.0) < 1e-9
    assert abs(rep.human_fpr["zenodo"] - 0.01) < 1e-9
    # unsure: 1 of 120 items
    assert abs(rep.unsure_rate - 1 / 120) < 1e-9


def test_meets_targets_false_on_empty_slices():
    # An empty report (no bot or human slices) must not trivially "meet targets".
    rep = Report(bot_recall={}, human_fpr={}, human_client_flag_rate={},
                 unsure_rate=0.0, latency_p50=0.0, latency_p95=0.0, n=0)
    assert rep.meets_targets() is False


def test_meets_targets_logic():
    assert evaluate(items()).meets_targets() is True
    bad = items() + [
        EvalItem("bot", "no", 0.1, tool="nikto", source="lab", latency_s=0.05)
        for _ in range(5)
    ]  # drags nikto recall below 0.90
    assert evaluate(bad).meets_targets() is False
