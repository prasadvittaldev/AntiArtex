"""Fine-tune the Laya English checkpoint into the bot judge.

Thin wrapper over ``laya.train.finetune`` pinned to the base checkpoint, with
option-order shuffling on (the choice question has a fixed two-option order
otherwise). Rows are the ``{state, questions, expected}`` JSONL that
``antiartex.dataset.build_rows`` produces.
"""
from __future__ import annotations

from pathlib import Path

__all__ = ["BASE_CHECKPOINT", "finetune_judge"]

BASE_CHECKPOINT = "convaiinnovations/laya"


def finetune_judge(train_jsonl: str | Path, out_dir: str | Path,
                   eval_jsonl: str | Path | None = None,
                   base: str = BASE_CHECKPOINT, device: str = "auto") -> dict:
    from laya.train import TrainConfig, finetune

    cfg = TrainConfig(
        shuffle_options=("choice",),
        eval_data=str(eval_jsonl) if eval_jsonl else None,
    )
    return finetune(str(train_jsonl), base, str(out_dir), cfg, device=device)
