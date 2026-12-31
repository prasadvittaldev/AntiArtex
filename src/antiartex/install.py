"""`antiartex install`: check nginx, find the access log, and print the exact
one-command setup. Safe by default.

It does **not** edit nginx config, enable blocking, or reload nginx. Editing a
web server's config and restarting it is the operator's call and needs root; the
installer prints the lines to add and the commands to run. ``--apply`` performs
only the safe, reversible step: creating an empty deny-include file.

The detection daemon (``tinybotd``, from the vendored ``antiartex-core/``) is a
C build in ``antiartex-core/build`` and is not shipped in the wheel. Without it
the detector is rule-only (about 4/60 on stealth), so install fails loudly if it
is missing.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

from .engine import DEFAULT_DIR

__all__ = ["find_access_log", "nginx_include_line", "log_format_snippet",
           "DEFAULT_LOG", "install"]

DEFAULT_LOG = "/var/log/nginx/access.log"
_ACCESS_LOG = re.compile(r"^\s*access_log\s+(\S+)", re.M)


def find_access_log(nginx_dump: str, default: str = DEFAULT_LOG) -> str:
    """First real, tailable access-log path in `nginx -T` output, else the
    default. Skips ``off``, ``syslog:`` sinks and ``$variable`` targets."""
    for m in _ACCESS_LOG.finditer(nginx_dump):
        path = m.group(1).rstrip(";")
        if path == "off" or path.startswith("syslog:") or "$" in path:
            continue
        return path
    return default


def nginx_include_line(block_file: str) -> str:
    return f"    include {block_file};"


def log_format_snippet() -> str:
    return ('    log_format combined \'$remote_addr - $remote_user [$time_local] '
            '"$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"\';')


def _engine_ok() -> bool:
    d = Path(DEFAULT_DIR)
    return all((d / f).exists() for f in
               ("tinybotd", "core-v1-k5.txt", "path-table-v2.tsv"))


def install(apply: bool = False, access_log: str | None = None,
            block_file: str = "/etc/nginx/antiartex-deny.conf") -> int:
    out = print
    if not _engine_ok():
        print("error: detection daemon not built. Run: bash antiartex-core/build.sh",
              file=sys.stderr)
        return 1

    nginx = shutil.which("nginx")
    dump = ""
    if nginx:
        try:
            dump = subprocess.run([nginx, "-T"], capture_output=True, text=True,
                                  timeout=10).stdout
        except (OSError, subprocess.SubprocessError):
            dump = ""
    log = access_log or find_access_log(dump)

    out("AntiArtex install")
    out("=================")
    out(f"nginx:       {nginx or 'NOT FOUND (install nginx, or pass --access-log)'}")
    out(f"access log:  {log}")
    out(f"deny file:   {block_file}")
    out("")
    out("1. Ensure your nginx access log uses a parseable combined format:")
    out(log_format_snippet())
    out("")
    out("2. To enable blocking, add this inside the http {} block and reload nginx")
    out("   (root; the monitor never reloads nginx itself):")
    out(nginx_include_line(block_file))
    out("   sudo nginx -t && sudo nginx -s reload")
    out("")
    out("3. Run the monitor (choose a mode):")
    out(f"   antiartex monitor {log}                       # alert only (recommended)")
    out(f"   antiartex monitor {log} --mode block-confirmed --block-file {block_file}")
    out(f"   antiartex monitor {log} --mode block-all       --block-file {block_file}")
    out("")
    out("   Blocking risk: any IP is judged from an access log, so a page that")
    out("   force-loads a probe URL (e.g. <img src=\"https://you/.env\">) can make an")
    out("   ordinary visitor's browser look like a scanner and get their IP blocked.")
    out("   Prefer alert mode; if you block, review the deny file. XFF is never")
    out("   blocked (spoofable) -- use nginx realip to block behind a proxy.")
    out("")

    if apply:
        bf = Path(block_file)
        try:
            bf.parent.mkdir(parents=True, exist_ok=True)
            if not bf.exists():
                bf.write_text("# AntiArtex blocked clients (nginx deny include)\n")
                out(f"created empty deny file: {bf}")
            else:
                out(f"deny file already exists: {bf}")
        except OSError as e:
            print(f"error: could not create {bf}: {e} (try sudo)", file=sys.stderr)
            return 1
    else:
        out("(dry run -- re-run with --apply to create the deny file)")
    return 0
