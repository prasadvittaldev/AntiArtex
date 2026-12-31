#!/usr/bin/env bash
# Control the isolated attack lab. Usage: lab.sh up|down|reset|smoke|attack ...
set -euo pipefail
cd "$(dirname "$0")"
COMPOSE="docker compose -f docker-compose.yml"
case "${1:-}" in
  up)    $COMPOSE up -d ;;
  down)  $COMPOSE down ;;
  reset) $COMPOSE down -v; : > logs/access.log ;;
  smoke) $COMPOSE exec -T proxy wget -qO- http://127.0.0.1/ >/dev/null && tail -n1 logs/access.log ;;
  # Attack tools run as throwaway `docker run` containers on the lab network and
  # tag requests with an X-Run-Id header; see capture/evasive_tools.sh and
  # capture/drive_curl.sh for the live-run drivers.
  *) echo "usage: lab.sh up|down|reset|smoke" >&2; exit 2 ;;
esac
