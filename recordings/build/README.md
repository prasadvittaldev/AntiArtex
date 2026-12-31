# Explainer-video build scripts

These are the exact scripts used to produce
[`recordings/antiartex-explainer.mp4`](../antiartex-explainer.mp4) (and the per-scene
clips in [`recordings/scenarios/`](../scenarios/)). Every terminal segment is a **real
asciinema capture of the actual `antiartex` CLI** — not a mock-up. The only
authored inputs are the sample access logs (`make_logs.py`), which use public
attacker IP ranges so the blocking demo is actually permitted.

Running `make.sh` on a machine with the toolchain below reproduces the video
(verified: 1280×720, ~34.9 s, identical content crops).

## Pipeline

```
make_logs.py   ->  combined-format access logs for 3 scenarios
     │
ptyrun.py      ->  fixed 30x110 PTY so the recorded width is deterministic
     │
asciinema rec  ->  scene{1..4}.cast   (records `scenes.sh N` running the real CLI)
     │
agg            ->  scene{1..4}.gif     (github-dark theme, font-size 20)
ffmpeg         ->  scene{1..4}.mp4     (even dimensions, yuv420p)
     │
render_cards.py->  intro/outro/overlay PNGs (logo chip + "Created by Prasad
     │              Vittaldev" watermark), rendered with Playwright
getcrop.py     ->  deterministic content bounding box per scene (numpy)
build.sh       ->  crop -> scale onto a #161920 canvas -> overlay watermark ->
                   intro + 4 scenes + outro, concatenated -> explainer.mp4
```

## Files

| File | Role |
|------|------|
| `make.sh` | one-command orchestrator: `record.sh` → `render_cards.py` → `build.sh` |
| `record.sh` | records the 4 scenes and renders each cast to mp4 |
| `scenes.sh` | the 4 scenario scripts (detection / ban / frameworks / install) |
| `make_logs.py` | generates the sample access logs |
| `ptyrun.py` | fixed-size PTY wrapper (generic) |
| `render_cards.py` | intro / outro / transparent-overlay PNGs via Playwright |
| `getcrop.py` | numpy content-bbox detector (replaces unreliable `cropdetect`) |
| `build.sh` | compositing + concatenation |

## Requirements

- **ffmpeg**, **bash**, **curl**
- **asciinema** on `PATH` (e.g. `uv tool install asciinema`)
- **agg** ≥ 1.9 — the ~16 MB asciicast→gif binary is **not vendored**; `record.sh`
  downloads it to `$WORK/agg` from the asciinema release page if missing, or set
  `AGG=/path/to/agg`.
- the **`antiartex` CLI** importable (the project `.venv`), with `antiartex-core`
  built (`bash antiartex-core/build.sh`)
- a Python with **numpy** (the project `.venv`) for `getcrop.py`
- a Python with **Playwright** + its Chromium (`pip install playwright && playwright install chromium`) for `render_cards.py`

## Usage

```bash
# from the repo root, with the project .venv set up and the core engine built:
bash recordings/build/make.sh
```

Environment overrides (all have defaults):

| Var | Default | Meaning |
|-----|---------|---------|
| `WORK` | fresh `mktemp -d` | scratch build directory |
| `ANTIARTEX_BIN` | `$REPO/.venv/bin` | dir holding the `antiartex` CLI |
| `NUMPY_PY` | `$REPO/.venv/bin/python` | Python with numpy (for `getcrop.py`) |
| `PLAYWRIGHT_PY` | `python3` | Python with Playwright (for `render_cards.py`) |
| `AGG` | `$WORK/agg` | path to the `agg` binary |
| `OUT_MP4` | `$WORK/antiartex-explainer.mp4` | final output path |

`make.sh` builds into `$WORK` and does **not** overwrite the committed
`recordings/antiartex-explainer.mp4`; it prints the `cp` command to publish the
result if you want to.
