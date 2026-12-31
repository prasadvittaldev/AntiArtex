"""Catalogue classic attack tools and slice their requests out of the proxy
log by run id. Every classic-tool run is labelled ``bot``.

Live runs are driven by the capture shell scripts (``capture/evasive_tools.sh``,
``capture/drive_curl.sh``, ``capture/evasive_client.py``), which launch each tool
with ``docker run`` on the lab network and tag its requests with an
``X-Run-Id`` header. nginx logs that header as the trailing field, and
``filter_run_id`` below reads it back. ``tools.yaml`` is the catalogue those
scripts and tests draw on.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from ..logmodel import Request, parse_combined

__all__ = ["ToolSpec", "load_tools", "filter_run_id", "label_for"]

_REPO = Path(__file__).resolve().parents[3]
_TOOLS_YAML = _REPO / "capture" / "tools.yaml"
_LAST_QUOTED = re.compile(r'"([^"]*)"\s*$')


@dataclass
class ToolSpec:
    name: str
    image: str
    cmd: list[str]
    speeds: dict[str, list[str]]
    user_agents: list[str]


def load_tools(path: Path | None = None) -> list[ToolSpec]:
    data = yaml.safe_load((path or _TOOLS_YAML).read_text())
    return [ToolSpec(**entry) for entry in data]


def label_for(run_id: str) -> str:
    return "bot"


def filter_run_id(log_path: Path, run_id: str) -> list[Request]:
    """Return the parsed requests whose trailing X-Run-Id field equals run_id."""
    out: list[Request] = []
    for line in Path(log_path).read_text().splitlines():
        m = _LAST_QUOTED.search(line)
        if not m or m.group(1) != run_id:
            continue
        r = parse_combined(line)
        if r is None:
            continue
        r.run_id = run_id
        r.label = label_for(run_id)
        out.append(r)
    return out
