"""Gradient-boosted-tree baseline on the numeric features, as a check that
Laya earns its cost. Feature dicts are vectorised against a fixed key order
learned at fit time.
"""
from __future__ import annotations

from dataclasses import dataclass

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier

__all__ = ["BaselineModel", "train_baseline", "predict_proba"]


@dataclass
class BaselineModel:
    clf: HistGradientBoostingClassifier
    keys: list[str]


def _vectorise(feat: dict[str, float], keys: list[str]) -> list[float]:
    return [float(feat.get(k, 0.0)) for k in keys]


def train_baseline(features: list[dict[str, float]], labels: list[str]) -> BaselineModel:
    keys = sorted({k for f in features for k in f})
    X = np.array([_vectorise(f, keys) for f in features], dtype=float)
    y = np.array([1 if lbl == "bot" else 0 for lbl in labels])
    clf = HistGradientBoostingClassifier(max_iter=200, random_state=0)
    clf.fit(X, y)
    return BaselineModel(clf=clf, keys=keys)


def predict_proba(model: BaselineModel, feat: dict[str, float]) -> float:
    X = np.array([_vectorise(feat, model.keys)], dtype=float)
    return float(model.clf.predict_proba(X)[0, 1])
