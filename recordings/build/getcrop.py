#!/usr/bin/env python3
"""Print an ffmpeg crop= value (W:H:X:Y) for the content box of a late frame.

A deterministic replacement for ffmpeg's cropdetect, which is unreliable on the
sparse dark terminal frames agg produces. Requires numpy (run it with an
interpreter that has numpy, e.g. the project .venv).
"""
import subprocess, sys
import numpy as np

vid = sys.argv[1]
# frame size
pr = subprocess.run(["ffprobe", "-v", "error", "-select_streams", "v:0",
    "-show_entries", "stream=width,height", "-of", "csv=p=0:s=x", vid],
    capture_output=True, text=True).stdout.strip()
W, H = (int(x) for x in pr.split("x"))
# grab a late frame as raw gray
raw = subprocess.run(["ffmpeg", "-v", "error", "-sseof", "-1", "-i", vid,
    "-frames:v", "1", "-f", "rawvideo", "-pix_fmt", "gray", "-"],
    capture_output=True).stdout
img = np.frombuffer(raw[:W * H], dtype=np.uint8).reshape(H, W)
mask = img > 70
rows = np.where(mask.any(axis=1))[0]
cols = np.where(mask.any(axis=0))[0]
if len(rows) == 0 or len(cols) == 0:
    print(f"{W}:{H}:0:0"); sys.exit()
pad = 18
y1 = max(0, rows.min() - pad); y2 = min(H, rows.max() + pad)
x1 = max(0, cols.min() - pad); x2 = min(W, cols.max() + pad)
cw = (x2 - x1) & ~1
ch = (y2 - y1) & ~1
print(f"{cw}:{ch}:{x1}:{y1}")
