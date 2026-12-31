import pytest

from antiartex.judge import Judge, fit_cutoffs


def test_cutoffs_order_and_band():
    # overlapping distributions so an unsure band exists
    probs = [i / 100 for i in range(71)] + [i / 100 for i in range(30, 101)]
    labels = ["real_user"] * 71 + ["bot"] * 71
    lower, upper = fit_cutoffs(probs, labels, target_unsure=0.2)
    assert 0.0 <= lower < upper <= 1.0
    assert sum(lower < p < upper for p in probs) / len(probs) <= 0.2
    j = Judge(prob_fn=lambda s: (lower + upper) / 2, lower=lower, upper=upper)
    assert j.verdict("x", n_requests=50)[0] == "unsure"
    assert Judge(prob_fn=lambda s: 0.99, lower=lower, upper=upper).verdict("x", 50)[0] == "yes"
    assert Judge(prob_fn=lambda s: 0.01, lower=lower, upper=upper).verdict("x", 50)[0] == "no"


def test_cutoffs_refuse_tiny_or_single_class():
    with pytest.raises(ValueError):
        fit_cutoffs([0.5, 0.6], ["bot", "bot"], target_unsure=0.15)  # too few
    with pytest.raises(ValueError):
        fit_cutoffs([0.1 * i for i in range(20)], ["bot"] * 20)  # single class


def test_cutoffs_refuse_single_sample_minority_class():
    # n >= min_fold but one class has a single sample: a 0.99/0.10 quantile over
    # one value is a meaningless cutoff and must be refused, not emitted.
    probs = [0.1 * i for i in range(9)] + [0.95]
    labels = ["bot"] * 9 + ["real_user"]
    with pytest.raises(ValueError):
        fit_cutoffs(probs, labels)


def test_judge_question_matches_training_criteria():
    # Laya feeds the criteria text to the model, so inference must pose the same
    # question as training (dataset.build_rows), or the first retrain is skewed.
    from antiartex import dataset
    from antiartex.judge import _question

    q = _question()["is_bot"]
    assert q["criteria"] == dataset.CRITERIA
    assert q["instructions"] == dataset.INSTRUCTIONS


def test_judge_shortcircuits_short_window():
    def boom(_summary):
        raise AssertionError("model must not be called for a short window")

    j = Judge(prob_fn=boom, lower=0.2, upper=0.8, min_requests=10)
    verdict, prob = j.verdict("summary", n_requests=3)
    assert verdict == "unsure"


def test_well_separated_classes_are_not_widened_into_unsure():
    # the unsure rate is a ceiling, not a quota: near-perfect scores must get
    # verdicts, not fall just short of a cutoff pushed out to the extremes
    probs = [0.0] * 18 + [0.001] + [0.9990, 0.9991, 0.9992, 0.9993, 1.0]
    labels = ["real_user"] * 19 + ["bot"] * 5
    lower, upper = fit_cutoffs(probs, labels)
    j = Judge(prob_fn=lambda s: 0.9989, lower=lower, upper=upper)
    assert j.verdict("x", n_requests=10)[0] == "yes"
    assert Judge(lambda s: 0.002, lower, upper).verdict("x", 10)[0] == "no"
