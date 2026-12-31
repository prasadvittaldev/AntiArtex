#!/usr/bin/env bash
# Composite the four recorded scene mp4s + intro/outro cards into the explainer.
# Reads from $WORK: scene{1..4}.mp4, intro.png, outro.png, overlay.png
# Writes:  $OUT_MP4 (default $WORK/antiartex-explainer.mp4)
set -e
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
WORK="${WORK:?set WORK to the build working directory}"
OUT_MP4="${OUT_MP4:-$WORK/antiartex-explainer.mp4}"
BG=0x161920                              # exact agg github-dark background
OV="$WORK/overlay.png"
OUTDIR="$WORK/segments"; mkdir -p "$OUTDIR"

# deterministic content bounding box via numpy
NUMPY_PY="${NUMPY_PY:-$REPO/.venv/bin/python}"
getcrop() { "$NUMPY_PY" "$HERE/getcrop.py" "$1"; }

enc() {
  local in="$1" out="$2"
  local crop; crop="$(getcrop "$in")"
  local pre=""
  [ -n "$crop" ] && pre="crop=${crop},"
  ffmpeg -y -loglevel error -i "$in" -i "$OV" -filter_complex "
    color=c=${BG}:s=1280x720:r=30[bg];
    [0:v]${pre}scale=1180:580:force_original_aspect_ratio=decrease[t];
    [bg][t]overlay=(W-w)/2:(H-h)/2+22:shortest=1[v1];
    [v1][1:v]overlay=0:0[outv]" \
   -map "[outv]" -an -r 30 -c:v libx264 -pix_fmt yuv420p -preset medium -crf 20 \
   "$OUTDIR/$out"
  echo "  $out  crop=${crop:-none}"
}

echo "compositing scenes..."
enc "$WORK/scene1.mp4" scene1.mp4
enc "$WORK/scene2.mp4" scene2.mp4
enc "$WORK/scene3.mp4" scene3.mp4
enc "$WORK/scene4.mp4" scene4.mp4

card() { ffmpeg -y -loglevel error -loop 1 -t "$2" -i "$1" -r 30 \
  -vf "scale=1280:720,fade=t=in:st=0:d=0.4,fade=t=out:st=$(echo "$2-0.4"|bc):d=0.4" \
  -c:v libx264 -pix_fmt yuv420p -preset medium -crf 20 "$OUTDIR/$3"; }

echo "making intro/outro..."
card "$WORK/intro.png" 3.2 intro.mp4
card "$WORK/outro.png" 3.5 outro.mp4

echo "concatenating..."
cat > "$OUTDIR/list.txt" <<EOF
file 'intro.mp4'
file 'scene1.mp4'
file 'scene2.mp4'
file 'scene3.mp4'
file 'scene4.mp4'
file 'outro.mp4'
EOF
ffmpeg -y -loglevel error -f concat -safe 0 -i "$OUTDIR/list.txt" \
  -c:v libx264 -pix_fmt yuv420p -preset medium -crf 20 -movflags +faststart \
  "$OUT_MP4"

echo "=== done: $OUT_MP4 ==="
ffprobe -v error -show_entries format=duration,size -show_entries stream=width,height \
  -of default=noprint_wrappers=1 "$OUT_MP4"
