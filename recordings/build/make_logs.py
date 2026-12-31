#!/usr/bin/env python3
"""Generate readable combined-format access logs for the demo scenarios.

Writes <outdir>/{detect-mixed,ban-scanner,frameworks}.log.
Outdir is argv[1], else $WORK/scenarios, else ./scenarios.
The timestamps are only used relative to each other (the trigger counts
distinct probes/404s within a rolling window keyed on the log's own times),
so the absolute date does not matter.
"""
import os
import sys
from pathlib import Path

if len(sys.argv) > 1:
    OUT = Path(sys.argv[1])
else:
    OUT = Path(os.environ.get("WORK", ".")) / "scenarios"
OUT.mkdir(parents=True, exist_ok=True)

BASE = "30/Dec/2026:13:%02d:%02d +0000"


def line(ip, t, path, status, ua, ref="-", bytes_=153):
    mm, ss = divmod(t, 60)
    ts = BASE % (mm, ss)
    return (f'{ip} - - [{ts}] "GET {path} HTTP/1.1" {status} {bytes_} '
            f'"{ref}" "{ua}" "-"\n')


PROBES = ["/.env", "/.git/config", "/wp-login.php", "/admin/",
          "/phpmyadmin/", "/config.php", "/backup.sql", "/.aws/credentials",
          "/wp-config.php.bak", "/.ssh/id_rsa", "/server-status",
          "/actuator/env"]

MISSING = [f"/old/page-{i}.html" for i in range(10)] + \
          ["/legacy/home", "/2019/archive", "/cms/login", "/portal/"]

HUMAN = [("/", 200, "-"), ("/index.html", 200, "https://google.com/"),
         ("/about.html", 200, "/index.html"), ("/css/site.css", 200, "/"),
         ("/js/app.js", 200, "/"), ("/contact.html", 200, "/about.html"),
         ("/img/logo.png", 200, "/"), ("/pricing.html", 200, "/")]

CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/131.0 Safari/537.36")


# --- Scenario 1: detection (scanner + crawler + human) ---------------------
s1 = []
t = 0
for p in PROBES:                       # 45.146.164.110  -> yes / probe
    s1.append(line("45.146.164.110", t, p, 404, "python-requests/2.31")); t += 1
t = 0
for p in MISSING:                      # 185.220.101.5   -> yes / missing_pages
    s1.append(line("185.220.101.5", t, p, 404, "Mozilla/5.0 (compatible)")); t += 1
t = 0
for p, st, ref in HUMAN:               # 198.51.100.7    -> unsure (real human; never auto-banned)
    s1.append(line("198.51.100.7", t, p, st, CHROME,
                   ref if ref != "-" else "-")); t += 2
(OUT / "detect-mixed.log").write_text("".join(s1))


# --- Scenario 2: banning (one public scanner, block-confirmed) -------------
s2 = []
t = 0
for p in PROBES:                       # 91.240.118.172  -> yes / probe -> BAN
    s2.append(line("91.240.118.172", t, p, 404, "sqlmap/1.8")); t += 1
(OUT / "ban-scanner.log").write_text("".join(s2))


# --- Scenario 3: attack frameworks (tool-agnostic) -------------------------
tools = [
    ("45.146.164.110", "sqlmap/1.8",                 PROBES[:8]),
    ("185.220.101.5",  "ffuf/2.1",                   PROBES[:9]),
    ("91.240.118.172", "Mozilla/5.0 (Nikto/2.5.0)",  PROBES[:7]),
    ("193.142.146.35", "WPScan v3.8",
        ["/wp-login.php", "/wp-admin/", "/xmlrpc.php", "/wp-json/",
         "/wp-content/debug.log", "/wp-config.php.bak", "/readme.html"]),
]
s3 = []
for ip, ua, paths in tools:
    t = 0
    for p in paths:
        s3.append(line(ip, t, p, 404, ua)); t += 1
# a real browser mixed in -> should stay unsure (not flagged)
t = 0
for p, st, ref in HUMAN:
    s3.append(line("203.0.113.200", t, p, st, CHROME,
                   ref if ref != "-" else "-")); t += 2
(OUT / "frameworks.log").write_text("".join(s3))

for f in sorted(OUT.glob("*.log")):
    print(f, f.read_text().count("\n"), "lines")
