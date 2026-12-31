# ArcNetShield Bot Judge Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fine-tune a Laya "System 1" model that reads a client's last ≤100 HTTP requests (triggered by 404/401/403/rate) and answers yes / no / unsure to "is this a bot?", trained on lab-generated attacks (classic tools + AI agents including ARTEX) and real human logs.

**Architecture:** A pure-Python core (log parse → per-IP trigger → compressed summary text) feeds both a fine-tuned Laya checkpoint and a gradient-boosted-tree baseline. Attack traffic is generated in an isolated Docker lab (and, for ARTEX, an offline VM); human traffic comes from the Zenodo library logs plus real browsing of the lab. One dataset builder and one evaluation harness serve every model.

**Tech Stack:** Python 3.10, `uv`, pytest; Docker Compose (nginx + Juice Shop + DVWA + WordPress); `laya` (pinned), torch, transformers; scikit-learn / xgboost; stdlib `http.server` for the endpoint.

**Spec:** `docs/superpowers/specs/2026-12-30-bot-judge-design.md`

## Global Constraints

- Python 3.10+; manage the environment with `uv`.
- Laya pinned to commit `d4d5d4c` of `github.com/NandhaKishorM/laya`; base checkpoint `convaiinnovations/laya` (English, 421M, 512-token limit, 192 reserved for the question).
- Summary text ≤ 300 tokens, measured with Laya's own tokenizer.
- Attack tools reach **only** the lab network; no route to the internet or host LAN. ARTEX runs only in an offline VM, built from source after its `norma` library and build scripts are read.
- Client identity for grouping = **IP address only**. User-agent count/changes are features, never part of the key.
- Training question: one `choice` with id `is_bot`, criteria keys exactly `real_user` and `bot`; `expected` is one of those two strings. Never the `noul` type.
- Request **bodies** are never read or stored; only the request line, status, timing, user agent, referer.
- Labels are certain-by-construction: lab attacks tagged by run id; Zenodo by its `ROBOT` column; scripted browsers are `bot`; only real people are `real_user`.
- Splits are by run / session, never by window. Held-out-from-training test tools: nikto, gobuster, Strix; plus one held-out lab site.

## Review Focus

- **IPv6 / proxied client address:** `parse_combined` must keep a full IPv6 address and, when an `X-Forwarded-For` column is configured, group on the forwarded client, not the proxy. Pinned in Task 2.
- **Window that never reaches 10 requests:** trigger fires at 5 errors but the judge needs ≥10; such a client must be emitted as `not_judged`, not silently dropped or sent. Pinned in Task 3.
- **A path that is almost all one giant token** (long hash, data-URI, 2 KB query): the summary must placeholder/truncate it so one path cannot blow the 300-token budget. Pinned in Task 4.
- **Empty / malformed log line and missing referer (`-`):** parser returns `None` for garbage and normalises `-` to absent, so one bad line cannot abort an import. Pinned in Task 2.
- **All-one-class or tiny calibration fold:** cutoff fitting must refuse to emit cutoffs (and say so) rather than pick 0/1 when a class or the fold is too small. Pinned in Task 11.

---

### Task 1: Project scaffolding

**Files:**
- Create: `pyproject.toml`, `src/arcnetshield/__init__.py`, `tests/__init__.py`, `tests/test_smoke.py`, `.gitignore`, `README.md`

**Interfaces:**
- Produces: importable package `arcnetshield` with `__version__: str`.

- [ ] **Step 1:** Write `tests/test_smoke.py::test_imports` asserting `import arcnetshield` works and `arcnetshield.__version__` is a non-empty `str`.
- [ ] **Step 2:** Run `uv run pytest tests/test_smoke.py -v` → FAIL (module not found).
- [ ] **Step 3:** Create `pyproject.toml` (project name `arcnetshield`, `requires-python=">=3.10"`, dev dep `pytest`, `src/` layout) and `src/arcnetshield/__init__.py` with `__version__ = "0.0.1"`. `.gitignore` excludes `.venv/`, `data/`, `*.log`, `__pycache__/`, model checkpoints, `captures/`.
- [ ] **Step 4:** Run the test → PASS.
- [ ] **Step 5:** `git init` (branch `main`), then commit all with `chore: project scaffolding`.

---

### Task 2: Combined-log parser

**Files:**
- Create: `src/arcnetshield/logmodel.py`, `tests/test_logmodel.py`

**Interfaces:**
- Produces: `@dataclass Request` with fields `ts: float`, `client_ip: str`, `method: str`, `path: str`, `query: str`, `status: int`, `bytes: int`, `referer: str | None`, `user_agent: str`, `run_id: str | None = None`, `label: str | None = None`.
- Produces: `parse_combined(line: str, xff: bool = False) -> Request | None`.

- [ ] **Step 1:** Write `tests/test_logmodel.py` with: `test_parses_combined` (a real nginx combined line → expected field values, `ts` as epoch seconds, `referer` `"-"` → `None`); `test_ipv6_client` (bracketed/para IPv6 kept whole); `test_xff_uses_forwarded_client` (with `xff=True`, a line whose last quoted field is `X-Forwarded-For` → `client_ip` is the first forwarded hop); `test_garbage_returns_none` (empty line and a truncated line → `None`); `test_query_split` (path and `?query` separated, path never contains `?`).
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement with a compiled regex for the combined format; parse the `[time]` with `email.utils.parsedate_to_datetime` or `%d/%b/%Y:%H:%M:%S %z`. Decide XFF column handling per the test.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: combined-log parser with IPv6 and XFF`.

---

### Task 3: Trigger engine

**Files:**
- Create: `src/arcnetshield/trigger.py`, `tests/test_trigger.py`

**Interfaces:**
- Consumes: `Request` (Task 2).
- Produces: `@dataclass TriggerConfig` with defaults `error_count=5`, `error_window_s=60`, `rate_count=30`, `rate_window_s=60`, `min_requests=10`, `max_window=100`, `cooldown_s=60`, `error_statuses=(401,403,404,429)`, `asset_suffixes=(...)`.
- Produces: `@dataclass Window` with `client_ip: str`, `reason: str` (`"error"|"rate"`), `requests: list[Request]`, `judged: bool`.
- Produces: `TriggerEngine(config)` with `feed(req: Request) -> Window | None` (emitted when a trigger fires and cooldown allows) and `flush() -> list[Window]` (end-of-stream, emits short clients as `judged=False`).

- [ ] **Step 1:** Write tests: `test_error_trigger_fires_at_threshold` (5 × 404 in 60 s → one `Window`, `reason="error"`, ≤100 requests, most recent kept); `test_rate_trigger_ignores_assets` (40 `.css`/`.png` in 10 s → no window; 30 page requests → window `reason="rate"`); `test_min_requests_marks_not_judged` (6 × 404 then stream ends → `flush()` yields `Window` with `judged=False`); `test_cooldown` (second trigger within 60 s of the first for one IP → suppressed); `test_two_ips_independent`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement per-IP sliding deques; asset classification by suffix from config. `feed` returns at most one window per call.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: per-IP trigger engine`.

---

### Task 4: Summary + features

**Files:**
- Create: `src/arcnetshield/summary.py`, `tests/test_summary.py`

**Interfaces:**
- Consumes: `Window` (Task 3).
- Produces: `features(window: Window) -> dict[str, float]` (numeric, for the baseline: counts, duration, gap median/std, longest pause, burst count, status fractions, method fractions, asset fraction, referer fraction, unique-path ratio, repeated-path max, path-depth mean, user-agent count, ua-change-after-error flag, api-doc-without-assets flag, made-up-path-before-404 flag).
- Produces: `scrub_path(path: str) -> str` (hex/base64/long numeric segments → `<id>`; segment > 40 chars truncated) and `summarize(window: Window, max_tokens: int = 300, tokenizer=None) -> str`.

- [ ] **Step 1:** Write tests: `test_features_basic` (hand-built window → known fractions); `test_scrub_path` (`/user/4f3a..`, `/p/1234567` → `<id>`; 2 KB segment truncated); `test_summary_token_budget` (window of 100 varied requests → `len(tokenizer.encode(summary)) <= 300`, using Laya's tokenizer; representative paths capped at ~12, errors first); `test_summary_drops_host_date_ip` (no hostname/date/IP string present in output).
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement. Load the tokenizer via `laya`'s checkpoint tokenizer; allow a passed-in tokenizer so the test can inject a cached one. Greedily drop representative paths until under budget.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: window summary text and numeric features`.

---

### Task 5: Isolated attack lab

**Files:**
- Create: `lab/docker-compose.yml`, `lab/nginx/proxy.conf`, `lab/lab.sh`, `tests/test_lab_smoke.py`

**Interfaces:**
- Produces: a lab that, when up, serves Juice Shop, DVWA, WordPress and a static nginx site behind one reverse proxy writing **combined** logs (with `$host` and an injected `X-Run-Id` request header echoed into the log) to `lab/logs/access.log`. An internal Docker network with `internal: true` (no egress). `lab.sh up|down|reset`.

- [ ] **Step 1:** Write `tests/test_lab_smoke.py::test_proxy_log_format` that parses a committed sample `lab/logs/sample.log` line with `parse_combined` and asserts fields resolve (this runs without Docker in CI). Mark a `@pytest.mark.docker` `test_lab_up` that (when Docker is present) runs `lab.sh up`, curls the proxy, and asserts a line appears in `access.log`.
- [ ] **Step 2:** Run non-docker test → FAIL (no sample).
- [ ] **Step 3:** Author compose (pin image tags), proxy config with a run-id log field, isolated network, and `lab.sh`. Capture one real line into `sample.log`.
- [ ] **Step 4:** Run non-docker test → PASS; run `lab.sh up` manually and confirm the docker test passes on this machine.
- [ ] **Step 5:** Commit `feat: isolated attack lab`.

---

### Task 6: Classic-tool capture

**Files:**
- Create: `src/arcnetshield/capture/classic.py`, `capture/tools.yaml`, `tests/test_classic_capture.py`

**Interfaces:**
- Produces: `run_tool(spec: ToolSpec, target: str, run_id: str) -> Path` that launches a containerised tool against the lab with a given user agent and speed, waits, and returns the log slice tagged with `run_id`. `tools.yaml` lists ffuf, gobuster, nikto, sqlmap, hydra, nuclei, ZAP, Scrapy, headless Playwright, each with ≥2 speed profiles and default + browser-like UA.
- Produces: `label_for(run_id) -> "bot"`.

- [ ] **Step 1:** Write `test_tools_yaml_valid` (every entry has name, image/cmd, ≥2 speeds, a UA) and `test_run_id_tagging` (a captured slice filters to only its run id). Use a recorded fixture log for the tagging test; mark the live `run_tool` test `@pytest.mark.docker`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement the runner (reuse the design's observed defaults: ffuf 40 threads, nuclei `-rl 50`, sqlmap `--level 2`, slow variants with `--delay`/lower threads). Each run writes/filters by the `X-Run-Id` header.
- [ ] **Step 4:** Run fixture tests → PASS; capture a first real batch on this machine.
- [ ] **Step 5:** Commit `feat: classic attack-tool capture`.

---

### Task 7: Zenodo human importer

**Files:**
- Create: `src/arcnetshield/capture/zenodo.py`, `tests/test_zenodo.py`

**Interfaces:**
- Produces: `import_sessions(path: str) -> Iterator[tuple[list[Request], str]]` yielding (requests, label) from `public_v2.json`, label from the session's `ROBOT` flag (`"bot"`/`"real_user"`), hashed URL tails scrubbed to `<id>`, host/date dropped.

- [ ] **Step 1:** Write `test_import_sessions` against a small committed fixture slice of the Zenodo JSON: correct request count, label mapping, hashed-tail scrubbing, timestamps parsed.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement streaming parse (the file is 3.2 GB; use `ijson` or line batching — do not load whole). Verify the `ROBOT` labelling method against the dataset README and record the finding in a comment.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: Zenodo human-log importer`.

---

### Task 8: Synthetic confused-human + real browsing capture

**Files:**
- Create: `src/arcnetshield/capture/humans.py`, `capture/human_tasks.md`, `tests/test_humans.py`

**Interfaces:**
- Produces: `synth_confused(site: str, n: int, seed: int) -> list[Request]` (broken links, missing images, mistyped URLs, forgotten passwords, expired logins) labelled `real_user` with a `synthetic=True` marker; and a browsing-capture note (`human_tasks.md`) plus `capture_browsing(person_id: str) -> Path` that slices the proxy log for a manually-browsed session, split by `person_id`.
- Produces: synthetic sessions are usable in **training only** (carry `synthetic=True`); real browsing is the only `real_user` test data.

- [ ] **Step 1:** Write `test_synth_is_reproducible` (same seed → same requests; labelled `real_user`, `synthetic=True`) and `test_synth_trips_error_trigger` (a mistyped-URL session produces ≥5 4xx).
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement generator; write the task cards.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: synthetic + real human capture`.

---

### Task 9: Dataset builder

**Files:**
- Create: `src/arcnetshield/dataset.py`, `tests/test_dataset.py`

**Interfaces:**
- Consumes: `Window`, `summarize`, `features`, source labels.
- Produces: `windows_from_sources(...) -> Iterator[Window]` (runs the trigger over every source, keeping only trigger-firing windows) and `build_rows(windows) -> list[dict]` emitting `{"state": <summary>, "questions": {"is_bot": {"type":"choice","instructions": <fixed text>, "criteria": {"real_user": "...", "bot": "..."}}}, "expected": "<label>"}`.
- Produces: `split(rows, held_out_tools, held_out_site, by)` → train/val/test with **no** run or session spanning splits; plus a `ua_removed` variant of the test set.

- [ ] **Step 1:** Write tests: `test_row_schema` (matches Laya's `{state,questions,expected}`; criteria keys exactly `real_user`,`bot`); `test_split_no_leakage` (no run_id/session in two splits); `test_held_out_tools_absent_from_train` (nikto/gobuster/Strix only in test); `test_synthetic_excluded_from_test`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement. Validate one emitted row loads through `laya.train.read_jsonl` + `items_from_rows` without skipping.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: dataset builder and leakage-safe splits`.

---

### Task 10: Baseline + rule comparators

**Files:**
- Create: `src/arcnetshield/baseline.py`, `src/arcnetshield/agentrule.py`, `tests/test_baseline.py`

**Interfaces:**
- Produces: `train_baseline(train_rows_features, labels) -> model` and `predict_proba(model, feats) -> float` (gradient-boosted trees on Task 4 features).
- Produces: `reads_like_agent(window: Window) -> bool` implementing the three ThreatDefence signals (API-doc burst without assets; link followed 2–60 s later with no referer; ≥5 thinking-pauses of 2–60 s with <10% referer), as a second comparator.

- [ ] **Step 1:** Write `test_baseline_learns_separable` (synthetic separable features → AUC > 0.9 on held set) and `test_agentrule_fires_on_recon_pattern` / `test_agentrule_silent_on_browser` using hand-built windows matching the design's 247-request recon profile and a normal browser profile.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement (xgboost or sklearn `HistGradientBoostingClassifier`; pick one and pin it).
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: GBT baseline and agent-behaviour rule`.

---

### Task 11: Laya fine-tune + verdict cutoffs

**Files:**
- Create: `src/arcnetshield/train_laya.py`, `src/arcnetshield/judge.py`, `tests/test_judge.py`

**Interfaces:**
- Produces: `finetune_judge(train_jsonl, out_dir, eval_jsonl=None) -> dict` wrapping `laya.train.finetune("…","convaiinnovations/laya",out_dir,TrainConfig(shuffle_options=("choice",), eval_data=eval_jsonl))`.
- Produces: `fit_cutoffs(probs, labels, target_unsure=0.15) -> tuple[float,float]` (lower, upper) and `Judge(out_dir, lower, upper)` with `verdict(summary_text) -> tuple[str,float]` returning `("yes"|"no"|"unsure", bot_prob)`; `< min_requests` short-circuits to `unsure`.

- [ ] **Step 1:** Write tests: `test_cutoffs_order` (lower ≤ upper; between → `unsure`); `test_cutoffs_refuse_tiny_fold` (all-one-class or n < min → raises/returns a sentinel, never 0/1 silently); `test_judge_shortcircuits_short_window`. Mark the real `finetune_judge` run `@pytest.mark.gpu` with a 50-row smoke dataset asserting the out_dir loads via `laya.load`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement. Pin the base commit; write `max_len`/`head_max_len` from the checkpoint. Cutoffs chosen on the **validation** split to hit the unsure cap while maximising separation.
- [ ] **Step 4:** Run CPU tests → PASS; run the GPU smoke on this machine.
- [ ] **Step 5:** Commit `feat: Laya fine-tune wrapper and yes/no/unsure judge`.

---

### Task 12: Evaluation harness

**Files:**
- Create: `src/arcnetshield/evaluate.py`, `tests/test_evaluate.py`

**Interfaces:**
- Consumes: any `predict(summary|features) -> (verdict, prob)`.
- Produces: `evaluate(judge, test_rows, metadata) -> Report` with: bot-caught per held-out tool, false-positive per human source (lab / error-triggered / Zenodo) **not pooled**, overall unsure rate, p50/p95 latency, human-clients-flagged-once share, and the `ua_removed` delta. `Report.meets_targets() -> bool` against the spec's 90% / 1% / 15% / 200 ms.

- [ ] **Step 1:** Write `test_report_math` (synthetic predictions → exact recall/FPR/unsure numbers) and `test_meets_targets_logic`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement; include a Markdown dump of the per-slice table.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: sliced evaluation harness`.

**Checkpoint:** run Tasks 6–12 end to end on real data (classic tools + humans only). If the baseline matches/beats Laya or targets are missed, stop and report to the user before Task 13 (per spec).

---

### Task 13: AI-agent capture (Strix / PentAGI / Pentest Swarm)

**Files:**
- Create: `src/arcnetshield/capture/agents.py`, `capture/agent_driver.py`, `lab/egress-allow.conf`, `tests/test_agents.py`

**Interfaces:**
- Produces: `run_agent(framework, target, run_id, model)` where `model` is a scripted stand-in (default, no key) or a local GPU model endpoint, with an allowlist proxy reaching only the model endpoint. Logs tagged by run id, label `bot`.

- [ ] **Step 1:** Write `test_scripted_driver_is_deterministic` (stand-in issues a fixed tool-call sequence → reproducible request log) and `test_egress_allowlist` (proxy config denies all but the model host).
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement the scripted driver and per-framework launch; keep agent containers on the isolated net plus the allowlist proxy only.
- [ ] **Step 4:** Run → PASS; capture a first agent batch.
- [ ] **Step 5:** Commit `feat: AI-agent capture with scripted/local driver`.

---

### Task 14: ARTEX source audit, offline VM run

**Files:**
- Create: `docs/artex-audit.md`, `vm/artex-vm.md`, `vm/build-artex.sh`, `src/arcnetshield/capture/artex.py`, `tests/test_artex.py`

**Interfaces:**
- Produces: an audit note (reading `norma` and ARTEX build scripts) with a go/no-go; a VM recipe (no internet after provisioning) that builds ARTEX from the pinned source and drives it with the scripted stand-in against the lab; log capture tagged `bot`.

- [ ] **Step 1:** Write `test_artex_capture_parses` against a recorded ARTEX log fixture (fields parse; recon-pattern features present).
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** **Gate:** complete `docs/artex-audit.md` first (read `norma` + build scripts; stop and report if anything looks unsafe). Then build in the VM, cut egress, run against the lab, export logs.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: ARTEX offline capture (post-audit)`.

---

### Task 15: Retrain + re-evaluate with agent data

**Files:**
- Modify: dataset inputs; re-run Tasks 9, 11, 12.

- [ ] **Step 1:** Rebuild rows including agent + ARTEX runs (Strix and one ARTEX run held out for test).
- [ ] **Step 2:** Re-fine-tune and re-fit cutoffs.
- [ ] **Step 3:** Run `evaluate`; dump the sliced report, including the ARTEX held-out slice reported separately.
- [ ] **Step 4:** Commit `feat: retrain with AI-agent and ARTEX data` with the report.

---

### Task 16: CLI log replay

**Files:**
- Create: `src/arcnetshield/cli.py`, `tests/test_cli.py`

**Interfaces:**
- Produces: `python -m arcnetshield.cli replay <logfile> [--xff] [--model dir]` that streams the log through the trigger and prints one JSON verdict per emitted window.

- [ ] **Step 1:** Write `test_cli_replay` on a fixture log → expected JSON lines (verdict, bot_probability, requests_seen, client_ip).
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement with `argparse`; reuse `TriggerEngine`, `summarize`, `Judge`.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: CLI log-replay`.

---

### Task 17: Local HTTP endpoint

**Files:**
- Create: `src/arcnetshield/serve.py`, `tests/test_serve.py`

**Interfaces:**
- Produces: `POST /judge` taking `{"requests": [ {method,path,status,ts,user_agent,referer}, … ]}` from a caller that already triggered, returning `{"verdict","bot_probability","requests_seen"}`; `<10` requests → `unsure`.

- [ ] **Step 1:** Write `test_judge_endpoint` (stdlib `http.server` + a stub Judge → correct JSON) and `test_short_window_unsure`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement on stdlib `http.server`; load the Judge once at startup.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat: local judge HTTP endpoint`.
