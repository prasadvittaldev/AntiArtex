#!/usr/bin/env bash
# Record the four CLI scenes with asciinema and render each to an mp4.
# Produces in $WORK: scene{1..4}.cast, scene{1..4}.gif, scene{1..4}.mp4
#
# Env:
#   WORK           build working directory (required)
#   ANTIARTEX_BIN  dir with the `antiartex` CLI (default $REPO/.venv/bin)
#   PY             python for ptyrun/asciinema wrapper (default python3)
#   AGG            path to the agg binary (default $WORK/agg; downloaded if missing)
set -e
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
WORK="${WORK:?set WORK to the build working directory}"
PY="${PY:-python3}"
export ANTIARTEX_BIN="${ANTIARTEX_BIN:-$REPO/.venv/bin}"
AGG="${AGG:-$WORK/agg}"
CASTS="$WORK/casts"; DEMO="$WORK/demo"
mkdir -p "$WORK" "$CASTS" "$DEMO"

# agg (asciicast -> gif). ~16 MB binary, not vendored; fetched on demand.
if [ ! -x "$AGG" ]; then
  echo "downloading agg..."
  curl -fsSL -o "$AGG" \
    https://github.com/asciinema/agg/releases/latest/download/agg-x86_64-unknown-linux-gnu
  chmod +x "$AGG"
fi
"$AGG" --version

# scenario logs -> $WORK/scenarios, then copy into the demo cwd
"$PY" "$HERE/make_logs.py" "$WORK/scenarios"
cp "$WORK"/scenarios/*.log "$DEMO"/

export DEMO_DIR="$DEMO"
for n in 1 2 3 4; do
  echo "=== recording scene $n ==="
  timeout 90 "$PY" "$HERE/ptyrun.py" \
    asciinema rec --overwrite -c "bash $HERE/scenes.sh $n" "$CASTS/scene$n.cast" \
    >/dev/null 2>&1
  echo "  scene$n exit=$? lines=$(wc -l < "$CASTS/scene$n.cast" 2>/dev/null)"
done

echo "=== rendering casts -> gif -> mp4 (uniform settings) ==="
for n in 1 2 3 4; do
  "$AGG" --theme github-dark --font-size 20 --speed 1.0 \
     --idle-time-limit 2 --last-frame-duration 2.5 \
     "$CASTS/scene$n.cast" "$WORK/scene$n.gif" >/dev/null 2>&1
  ffmpeg -y -loglevel error -i "$WORK/scene$n.gif" \
     -vf "scale=trunc(iw/2)*2:trunc(ih/2)*2" -pix_fmt yuv420p "$WORK/scene$n.mp4"
  printf "  scene%s  " "$n"
  ffprobe -v error -show_entries stream=width,height -show_entries format=duration \
     -of default=noprint_wrappers=1 "$WORK/scene$n.mp4" | tr '\n' ' '; echo
done
echo "=== record.sh done ==="
