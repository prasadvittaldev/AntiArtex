#!/usr/bin/env bash
# One command to rebuild recordings/antiartex-explainer.mp4 from scratch.
#
#   bash recordings/build/make.sh
#
# Steps: record 4 CLI scenes (record.sh) -> render intro/outro/overlay cards
# (render_cards.py) -> composite + concat (build.sh).
#
# Env you may want to set (all have sensible defaults; see build/README.md):
#   WORK           scratch build dir      (default: a fresh mktemp dir)
#   ANTIARTEX_BIN  dir with antiartex CLI (default: $REPO/.venv/bin)
#   NUMPY_PY       python with numpy      (default: $REPO/.venv/bin/python)
#   PLAYWRIGHT_PY  python with Playwright (default: python3)
#   OUT_MP4        final output path      (default: $WORK/antiartex-explainer.mp4)
set -e
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
export WORK="${WORK:-$(mktemp -d /tmp/antiartex-build.XXXXXX)}"
PLAYWRIGHT_PY="${PLAYWRIGHT_PY:-python3}"
echo "WORK=$WORK"

bash "$HERE/record.sh"
"$PLAYWRIGHT_PY" "$HERE/render_cards.py" "$WORK"
bash "$HERE/build.sh"

echo
echo "Explainer built at: ${OUT_MP4:-$WORK/antiartex-explainer.mp4}"
echo "To publish it, copy over the committed copy:"
echo "  cp \"${OUT_MP4:-$WORK/antiartex-explainer.mp4}\" \"$REPO/recordings/antiartex-explainer.mp4\""
