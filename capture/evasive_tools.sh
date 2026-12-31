#!/bin/bash
# Real tools with evasive settings, lab network only. Usage: evasive_tools.sh [runs]
cd "$(dirname "$0")/.." || exit 1
N=${1:-12}; NET=antiartex-lab_labnet
UAS=("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
     "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0")
REF="Referer: http://proxy/juice/"
r() { timeout 240 docker run --rm --network "$NET" "$@" >/dev/null 2>&1; }
for i in $(seq 1 "$N"); do
  n=$(printf %03d "$i"); ua=${UAS[$((i % 2))]}; wl="$PWD/captures/gb/gb_$n.txt:/w.txt:ro"
  d=$(( (i % 3) * 1000 + 300 ))  # 0.3, 1.3 or 2.3 s
  s=$(awk "BEGIN{print $d/1000}")
  r -v "$wl" ghcr.io/oj/gobuster:latest dir -u http://proxy -w /w.txt -a "$ua" -H "$REF" \
    -H "X-Run-Id: et_gobuster_$n" -t 1 --delay "${d}ms" -q &
  r -v "$wl" secsi/ffuf:latest -u http://proxy/FUZZ -w /w.txt -H "User-Agent: $ua" -H "$REF" \
    -H "X-Run-Id: et_ffuf_$n" -t 1 -p "$s" -mc all -noninteractive &
  r googlesky/sqlmap:latest -u "http://proxy/juice/rest/products/search?q=$i" --batch --level 1 \
    -A "$ua" --referer "http://proxy/juice/" -H "X-Run-Id: et_sqlmap_$n" --delay "$s" --flush-session &
  (( i % 4 == 0 )) && wait
done
wait
