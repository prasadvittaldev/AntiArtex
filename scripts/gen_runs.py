#!/usr/bin/env python3
"""Generate disjoint wordlists and per-run request lists for the capture.

curl-fuzz is the TRAIN tool, gobuster the HELD-OUT test tool; their path lists
are disjoint so held-out recall cannot be wordlist memorisation. Each run gets
a random UA, a random-size shuffled path subset, and a random few valid paths.

Writes: data/wordlists/{fuzz,gobuster,valid}.txt,
        captures/runs/cf_NNN.txt  (line 1 = UA, rest = paths)
        captures/gb/gb_NNN.txt     (shuffled path subset for gobuster -w)
"""
from __future__ import annotations

import random
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
WL = REPO / "data" / "wordlists"
RUNS = REPO / "captures" / "runs"
GB = REPO / "captures" / "gb"

# disjoint scanner path pools -------------------------------------------------
FUZZ = [
    ".env", ".git/config", ".git/HEAD", ".htaccess", ".htpasswd", ".DS_Store",
    "admin", "administrator", "admin.php", "wp-login.php", "wp-admin",
    "phpmyadmin", "pma", "dbadmin", "mysql", "backup.zip", "backup.tar.gz",
    "db.sql", "dump.sql", "config.php", "config.php.bak", "settings.py",
    ".aws/credentials", ".ssh/id_rsa", ".ssh/authorized_keys", "shell.php",
    "cmd.php", "c99.php", "r57.php", "xmlrpc.php", "server-status",
    "server-info", ".svn/entries", "web.config", "app.config", "credentials",
    "secrets.json", "id_rsa", "console", "actuator", "actuator/health",
    "actuator/env", "jenkins", "solr", "jolokia", "struts", "cgi-bin/test.cgi",
    "vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "api/swagger.json",
    "swagger-ui.html", "graphql", "wp-content/debug.log", "wp-config.php.bak",
    ".env.local", ".env.production", "telescope/requests", "_profiler/phpinfo",
    "phpinfo.php", "info.php", "test.php", "adminer.php", "elmah.axd",
    "owa/auth/logon.aspx", "autodiscover/autodiscover.xml", "ews/exchange.asmx",
    "manager/html", "host-manager/html", "nacos/v1/auth/users", "druid/index.html",
    "actuator/gateway/routes", "api/v1/pods", "api/v2/nodes", ".well-known/openid",
    "login.action", "config/getuser", "webtools/control/main", "boaform/admin",
    "GponForm/diag_Form", "cgi-bin/luci", "HNAP1", "setup.cgi", "currentsetting.htm",
    "wordpress/wp-login.php", "blog/wp-login.php", "old/wp-login.php",
    "cgi-bin/mainfunction.cgi", "remote/login", "global-protect/login.esp",
    "dana-na/auth/url_default/welcome.cgi", "api/jsonws/invoke", "tmui/login.jsp",
    "wls-wsat/CoordinatorPortType", "_ignition/execute-solution", "debug/default/view",
    "s/aaaa/_/", "xxxxxxxxxxxxx-nonexistent", "zzz-probe-404", "random-does-not-exist",
    "fckeditor/editor/filemanager", "ckfinder/ckfinder.html", "upload.php",
    "fileupload", "uploads/shell.jsp", "images/../../../etc/passwd",
    "index.php?page=../../../../etc/passwd", "?rest_route=/wp/v2/users",
]
GOBUSTER = [
    "backup", "backups", "old", "new", "tmp", "temp", "test", "testing",
    "dev", "development", "staging", "stage", "prod", "beta", "demo", "sandbox",
    "api-docs", "apidocs", "docs", "documentation", "internal", "private",
    "secret", "hidden", "data", "database", "files", "download", "downloads",
    "uploads", "media", "assets-old", "static-old", "cache", "logs", "log",
    "status", "health", "metrics", "monitor", "monitoring", "debug", "trace",
    "env", "configuration", "settings", "setup", "install", "installer",
    "migrate", "migration", "seed", "fixtures", "scripts", "bin", "lib",
    "includes", "inc", "core", "system", "sys", "vendor", "node_modules",
    "storage", "var", "run", "srv", "opt", "usr-local", "home-user",
    "portal", "dashboard", "panel", "cp", "controlpanel", "manage", "management",
    "accounts", "users-list", "members", "clients", "customers", "orders-export",
    "invoices", "reports", "export", "import", "sync", "webhook", "callback",
]
VALID = ["/", "/index.html", "/#/", "/robots.txt", "/favicon.ico",
         "/login", "/wp-login.php", "/css/main.css"]

UAS = [
    "python-requests/2.32.0", "curl/8.5.0", "Go-http-client/1.1",
    "Wget/1.21.4", "Nikto/2.5.0", "sqlmap/1.8", "masscan/1.3",
    "Mozilla/5.0 (compatible; Nmap Scripting Engine)", "libwww-perl/6.72",
    "python-httpx/0.27", "Java/17.0.2", "okhttp/4.12.0", "axios/1.7.2",
    "ZGrab/0.x", "Nuclei - Open-source project", "feroxbuster/2.10",
]


def main():
    assert not (set(FUZZ) & set(GOBUSTER)), "wordlists must be disjoint"
    for d in (WL, RUNS, GB):
        d.mkdir(parents=True, exist_ok=True)
    (WL / "fuzz.txt").write_text("\n".join(FUZZ) + "\n")
    (WL / "gobuster.txt").write_text("\n".join(GOBUSTER) + "\n")
    (WL / "valid.txt").write_text("\n".join(p.lstrip("/") for p in VALID) + "\n")

    rng = random.Random(1234)
    # 70 curl-fuzz runs
    for i in range(1, 71):
        ua = rng.choice(UAS)
        k = rng.randint(14, 32)
        paths = rng.sample(FUZZ, k)
        paths += rng.sample([v.lstrip("/") for v in VALID], rng.randint(0, 3))
        rng.shuffle(paths)
        lines = [ua] + ["/" + p for p in paths]
        (RUNS / f"cf_{i:03d}.txt").write_text("\n".join(lines) + "\n")
    # 30 gobuster runs, each a shuffled subset of the disjoint gobuster list
    for i in range(1, 31):
        k = rng.randint(18, 45)
        subset = rng.sample(GOBUSTER, k)
        rng.shuffle(subset)
        (GB / f"gb_{i:03d}.txt").write_text("\n".join(subset) + "\n")

    print(f"fuzz={len(FUZZ)} gobuster={len(GOBUSTER)} disjoint=OK")
    print(f"curl runs={len(list(RUNS.glob('cf_*.txt')))} "
          f"gobuster runs={len(list(GB.glob('gb_*.txt')))}")


if __name__ == "__main__":
    main()
