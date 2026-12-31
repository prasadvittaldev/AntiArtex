"""Turn Laya's calibrated bot-probability into a yes / no / unsure verdict.

The two cutoffs are fitted on validation data: the upper cutoff sits at the
human probabilities' 99th percentile, so "yes" costs about 1% of humans; the
lower cutoff sits at the bot probabilities' 10th percentile. Everything
between is "unsure", capped at ``target_unsure`` of samples. Fitting refuses a fold that is too small or single-class
rather than returning a degenerate 0/1.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

import numpy as np

__all__ = ["fit_cutoffs", "Judge"]

_MIN_FOLD = 10


_MIN_CLASS = 5


def fit_cutoffs(probs, labels, target_unsure: float = 0.15,
                min_fold: int = _MIN_FOLD, min_class: int = _MIN_CLASS) -> tuple[float, float]:
    probs = np.asarray(probs, dtype=float)
    bot = probs[np.array([l == "bot" for l in labels])]
    human = probs[np.array([l != "bot" for l in labels])]
    if len(probs) < min_fold or min(len(bot), len(human)) < min_class:
        raise ValueError(
            "cannot fit cutoffs: need >= %d samples and >= %d of each class "
            "(got %d, bot=%d, human=%d)" % (min_fold, min_class, len(probs), len(bot), len(human))
        )
    upper = float(np.quantile(human, 0.99))
    lower = float(np.quantile(bot, 0.10))
    if lower > upper:  # classes well separated: collapse the band to the midpoint
        lower = upper = (lower + upper) / 2
    # target_unsure is a ceiling: if the band holds too many samples, raise the
    # lower cutoff (costs recall, never false positives). Never widen the band.
    inside = np.sort(probs[(probs > lower) & (probs < upper)])
    allowed = int(target_unsure * len(probs))
    if len(inside) > allowed:
        lower = float(inside[len(inside) - allowed - 1])
    return lower, upper


def _question() -> dict:
    """The Laya question posed for BOTH training rows and inference, so the two
    ask the model the same thing. Criteria/instructions come from dataset."""
    from .dataset import CRITERIA, INSTRUCTIONS

    return {
        "is_bot": {
            "type": "choice",
            "instructions": INSTRUCTIONS,
            "criteria": dict(CRITERIA),
        }
    }


@dataclass
class Judge:
    prob_fn: Callable[[str], float]
    lower: float
    upper: float
    min_requests: int = _MIN_FOLD

    def verdict(self, summary_text: str, n_requests: int | None = None) -> tuple[str, float]:
        if n_requests is not None and n_requests < self.min_requests:
            return "unsure", 0.5
        p = self.prob_fn(summary_text)
        if p >= self.upper:
            return "yes", p
        if p <= self.lower:
            return "no", p
        return "unsure", p

    @classmethod
    def from_checkpoint(cls, model_dir, lower, upper, min_requests: int = _MIN_FOLD) -> "Judge":
        import laya

        agent = laya.load(model_dir)
        question = _question()

        def prob_fn(summary_text: str) -> float:
            res = agent.predict(summary_text, question)
            ans = res["answers"]["is_bot"]
            probs = ans.get("probabilities", {})
            return float(probs.get("bot", 1.0 if ans.get("choice") == "bot" else 0.0))

        return cls(prob_fn=prob_fn, lower=lower, upper=upper, min_requests=min_requests)
