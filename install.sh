#!/usr/bin/env bash
# One-command install + configure for AntiArtex on an nginx host.
#
#   bash install.sh [--apply] [--access-log PATH] [--block-file PATH]
#
# Builds the antiartex-core daemon, installs the antiartex CLI, then runs
# `antiartex install`, which checks nginx, finds the access log, and prints the
# exact setup steps. Nothing touches nginx config or reloads nginx: enabling
# blocking is the operator's root-owned step, printed at the end.
#
# AntiArtex reads an nginx ACCESS LOG. Access logs carry no request bodies, so a
# payload-in-POST agent is invisible to it. This hardens against ARTEX-style
# recon/scanning; it is not full protection. See docs/results-v4-antiartex.md.
set -euo pipefail

cd "$(dirname "$0")"

echo "[1/3] Building the detection daemon (antiartex-core)…"
if [ ! -x antiartex-core/build/tinybotd ]; then
    bash antiartex-core/build.sh
else
    echo "      already built."
fi

# antiartex-core is the vendored engine; its compiled daemon lives in a
# gitignored build dir, not in the wheel. Point the CLI at it explicitly so a
# non-editable install still finds it.
export ANTIARTEX_CORE="$PWD/antiartex-core/build"

echo "[2/3] Installing the antiartex CLI…"
if command -v uv >/dev/null 2>&1; then
    uv pip install -e . >/dev/null
    RUN="uv run antiartex"
else
    python3 -m pip install -e . >/dev/null
    RUN="antiartex"
fi
echo "      installed ($RUN). engine: $ANTIARTEX_CORE"
echo "      (set ANTIARTEX_CORE=$ANTIARTEX_CORE in the monitor's environment)"

echo "[3/3] Checking nginx and printing setup…"
$RUN install "$@"
