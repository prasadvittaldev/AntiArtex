#!/usr/bin/env bash
# One scenario per invocation: scenes.sh <1|2|3|4>
# Expects the scenario logs in $DEMO_DIR and the `antiartex` CLI on PATH.
#   DEMO_DIR      directory holding detect-mixed.log / ban-scanner.log / frameworks.log
#   ANTIARTEX_BIN directory to prepend to PATH (e.g. the project .venv/bin)
export PATH="${ANTIARTEX_BIN:-$PWD/.venv/bin}:$PATH"
cd "${DEMO_DIR:?set DEMO_DIR to the directory holding the scenario .log files}" || exit 1
export COLUMNS=110

B=$'\033[1;34m'   # blue
G=$'\033[1;32m'   # green prompt
C=$'\033[1;36m'   # cyan command
Y=$'\033[0;33m'   # dim yellow note
R=$'\033[0m'
D=$'\033[2m'

banner(){ printf "\n${B}==>  %s${R}\n\n" "$1"; sleep 1.1; }
note(){ printf "${D}%s${R}\n" "$1"; }
run(){ printf "${G}\$ ${C}%s${R}\n" "$*"; sleep 0.9; eval "$*"; echo; sleep 1.6; }

case "$1" in
1)
  banner "Detection  -  one scanner, one crawler, one real visitor"
  run "antiartex detect --all detect-mixed.log"
  note "45.146.164.110  recon paths, all 404   -> yes / probe"
  note "185.220.101.5   many missing pages     -> yes / missing_pages"
  note "198.51.100.7    real browser           -> unsure  (never auto-banned)"
  sleep 3
  ;;
2)
  banner "Live monitor  -  detect AND ban  (block-confirmed mode)"
  rm -f antiartex-deny.conf
  printf "${G}\$ ${C}antiartex monitor ban-scanner.log --mode block-confirmed --block-file antiartex-deny.conf${R}\n"
  sleep 0.9
  ( timeout -k 1 4 antiartex monitor ban-scanner.log --mode block-confirmed \
      --block-file antiartex-deny.conf --from-start --eval-every 6 ) 2>/dev/null
  echo; sleep 1.2
  banner "nginx deny file AntiArtex just wrote:"
  run "cat antiartex-deny.conf"
  note "nginx reload picks it up; the IP is now blocked."
  sleep 3
  ;;
3)
  banner "Any attack framework  -  it reads the log, not the tool"
  run "antiartex detect --all frameworks.log"
  note "sqlmap . ffuf . Nikto . WPScan   -> all yes / probe"
  note "real Chrome visitor              -> unsure  (not flagged)"
  sleep 3
  ;;
4)
  banner "One command to configure nginx"
  run "antiartex install --access-log /var/log/nginx/access.log"
  sleep 3
  ;;
esac
