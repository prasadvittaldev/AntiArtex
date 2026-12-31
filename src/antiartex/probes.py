"""Recognise requests that only make sense as probing.

Two tiers. Paths and payloads that no site links to count whatever the status.
Admin pages count only when the server refuses them, because on a site that
really has them the owner logs in there every day.
"""
from __future__ import annotations

import re
from functools import lru_cache
from urllib.parse import unquote_plus

__all__ = ["is_probe", "is_exploit_probe"]

_EXPLOIT_PATH = re.compile(
    r"(/\.(env|git|svn|hg|aws|ssh|docker|kube|vscode|idea|htpasswd|htaccess|ds_store|npmrc|bash_history)\b"
    r"|/etc/passwd|/proc/self|win\.ini|\.\./\.\."
    r"|/id_[rd]sa|\.(sql|bak|old|swp|orig|save|pem|key)(\.(gz|zip|tar))?$|\w~$"
    r"|/(backup|dump|db|database|www|site)s?\.(zip|tar|tgz|gz|rar|7z)"
    r"|/scripts/setup\.php|/wp-config|/phpinfo|/eval-stdin|/(web|app)\.config$"
    r"|/(shell|cmd|c99|r57|webshell)\.(php|jsp|aspx?)"
    r"|/(cgi-bin/(luci|test|printenv)|boaform|gponform|hnap1|_ignition|wls-wsat|jmx-console|tmui)\b)", re.I)
_ADMIN_PATH = re.compile(
    r"(/wp-(login\.php|admin)|/xmlrpc\.php|/(phpmyadmin|pma|adminer|mysqladmin|dbadmin)\b"
    r"|/administrator\b|/admin(\.php|/|$)|/(server-status|server-info|actuator|jolokia|solr|jenkins)\b"
    r"|/(host-)?manager/html|/owa/|/(swagger|openapi)|/graphi?ql\b)", re.I)
_PAYLOAD = re.compile(
    r"(\bunion\s+(all\s+)?select\b|\b(sleep|benchmark|pg_sleep|extractvalue|updatexml)\s*\("
    r"|\bwaitfor\s+delay\b|\binformation_schema\b|'\s*(or|and)\s+['\d]"
    r"|\b(and|or)\s+\d+\s*=\s*\d+|<script\b|\$\{jndi:|\.\./\.\.|/etc/passwd)", re.I)


@lru_cache(maxsize=65536)
def _match(path: str, query: str) -> tuple[bool, bool]:
    p, q = unquote_plus(unquote_plus(path)), unquote_plus(unquote_plus(query))
    return bool(_EXPLOIT_PATH.search(p) or _PAYLOAD.search(q) or _PAYLOAD.search(p)), bool(_ADMIN_PATH.search(p))


def is_exploit_probe(path: str, query: str) -> bool:
    """Only the exploit tier: a path or payload no site legitimately serves
    (``/.env``, ``union select``, ``/etc/passwd``). Status-independent and never
    produced by a logged-in admin, so it is safe as a sole corroborator."""
    return _match(path[:512], query[:1024])[0]


def is_probe(path: str, query: str, status: int) -> bool:
    exploit, admin = _match(path[:512], query[:1024])
    return exploit or (admin and 400 <= status < 500)
