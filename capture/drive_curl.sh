#!/bin/sh
# Runs inside curlimages/curl on the lab network. For each /runs/cf_NNN.txt:
# line 1 is the User-Agent, the rest are paths; replay them tagged X-Run-Id.
for f in /runs/cf_*.txt; do
  rid=$(basename "$f" .txt)
  ua=$(head -n 1 "$f")
  tail -n +2 "$f" | while IFS= read -r p; do
    [ -z "$p" ] && continue
    curl -s -o /dev/null --max-time 5 -A "$ua" -H "X-Run-Id: $rid" "http://proxy$p"
  done
done
echo "curl-fuzz runs complete"
