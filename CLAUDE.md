# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Status

Pipeline built; Laya fine-tuning is on hold. The current detector is `antiartex detect` (our rule plus the vendored core engine), tuned for ARTEX-style recon: see `docs/results-v4-antiartex.md` (latest) and `docs/results-v3-combined.md`. Read `docs/results-v1-baseline.md` and `docs/results-v2-core.md` before training or comparing models: the first results were a missing-referer artefact, and the Zenodo "human" labels include real scanners. AntiArtex reads an access log (no request bodies), so it hardens against recon/scanning, not full protection.

## Commands

- Tests: `uv run pytest -q -m 'not docker and not gpu'`; one test: `uv run pytest tests/test_judge.py::test_name`
- Build the engine once: `bash antiartex-core/build.sh` (vendored, frozen core engine; a fork of Tellbit, attribution in `NOTICE`)
- Batch detect: `uv run antiartex detect LOG`; evaluation: `scripts/eval_combined.py`
- Live monitor: `uv run antiartex monitor LOG [--mode alert|block-confirmed|block-all] [--block-file PATH]`
- Install/configure for nginx: `bash install.sh [--apply]`, or `antiartex install`
- Lab (internal network only, no published ports): `bash lab/lab.sh up|down|reset|smoke`
- Docker stack (nginx + Nginx UI + monitor, shared access log): `cd deploy && docker compose up --build` (see `deploy/README.md`)
- Checks: `uv run python scripts/confound_checks.py [--rebuild]`, then `scripts/evasive_checks.py`; core-engine comparison: `scripts/compare_v2.py`

## Architecture

Access log -> `logmodel` -> `trigger` (per IP, emits a `Window`) -> `summary` (numeric features and text) -> `judge` (probability plus cutoffs) -> yes/no/unsure, exposed by `cli` and `serve`. The shipped detector is `detect` (our `probes`/`trigger` rules beside patched `engine`), exposed batch by `cli detect` and live by `monitor` (tails the log, promotes unsure->yes on later evidence, optional blocking by mode); `install` configures nginx. `capture/` in `src` parses data sources; the top-level `capture/` holds the attack scripts run inside the lab.

## Intent

Train "System 1" models (fast, single forward pass, non-generative) on HTTP traffic logs to detect bots, scanners, brute-force attacks and CVE exploit attempts. The reference model is [convaiinnovations/laya](https://huggingface.co/convaiinnovations/laya); the final model choice is not settled.

## Laya facts that shape the design

From its model card and [GitHub repo](https://github.com/NandhaKishorM/laya). All performance numbers are self-reported by its authors.

- Takes a `state` (text or JSON) plus typed questions (`choice`, `score`, `noul` = yes/no) and returns answers with probabilities. Labels are supplied per request through `criteria`, not fixed at training time.
- The English checkpoint is ModernBERT-large plus a decision head (421M parameters, 512-token limit per question). The multilingual one is mmBERT-base (322M, 1024 tokens, up to 8192 with `max_len`). Apache-2.0.
- About 33-40 ms for one question and 103-332 questions/sec batched on a Tesla T4.
- The authors describe the base as something to specialise, not a zero-shot engine: it is near chance on their own zero-shot benchmark. It is also over-confident until its temperature is refitted, and weak with many labels (0.425 on 77 classes).
- Fine-tuning entry point: `laya.train.finetune` with a `train.jsonl`. We have not found its row schema documented; check the source.
- No published evaluation on HTTP logs or security data was found.

## Domain constraints

- Brute force and most scanning are only visible across requests, so the unit of classification cannot be a single log line for every class.
- Standard access logs omit request bodies and most headers, so exploits carried there cannot be detected from those logs.
- Log fields such as path, user agent and referer are attacker-controlled text, so treat them as adversarial model input.
