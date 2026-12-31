"""Synthetic "confused human" sessions, and a helper to slice real browsing.

Synthetic sessions (reproducible from a seed) populate the error-heavy human
corner the Zenodo data barely covers: broken links, missing images, mistyped
URLs, forgotten passwords, expired logins. They are labelled ``real_user`` and
marked ``synthetic=True`` so the dataset builder keeps them out of the test
set — only real browsing counts as human test data.
"""
from __future__ import annotations

import random
from pathlib import Path

from ..logmodel import Request

__all__ = ["synth_confused", "capture_browsing"]

_FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0"
_PAGES = ["/", "/juice/", "/wp/", "/wp/about", "/juice/search", "/contact", "/login"]
_ASSETS = ["/style.css", "/app.js", "/logo.png", "/hero.jpg"]
_T0 = 1_767_200_000.0  # a realistic recent epoch base, not 1970 (see v1 artefact)


def _nbytes(rng: random.Random, status: int) -> int:
    """Plausible response size: errors are small, pages and assets larger."""
    return rng.randint(350, 900) if status >= 400 else rng.randint(1200, 9000)


def _req(ts, ip, path, status, nbytes, ua=_FIREFOX, referer=None, method="GET"):
    return Request(ts=ts, client_ip=ip, method=method, path=path, query="",
                   status=status, bytes=nbytes, referer=referer, user_agent=ua,
                   label="real_user", synthetic=True)


def _session(rng: random.Random, ip: str, site: str) -> list[Request]:
    """One confused-but-human session: real pages, assets, and some errors.

    Referers are full URLs on ``site`` — relative referers were the v1
    missing-referer artefact that made the core engine score a clean browse as a bot.
    """
    base = site.rstrip("/")
    t = _T0 + rng.uniform(0, 86_400)
    reqs: list[Request] = []
    kind = rng.choice(["mistyped", "forgot_password", "broken_links", "normal"])
    home = rng.choice(_PAGES)
    home_url = base + home
    reqs.append(_req(t, ip, home, 200, _nbytes(rng, 200)))
    for asset in rng.sample(_ASSETS, k=rng.randint(1, 3)):
        t += rng.uniform(0.1, 0.5)
        reqs.append(_req(t, ip, asset, 200, _nbytes(rng, 200), referer=home_url))

    if kind == "mistyped":
        # a typed, mistyped URL carries no referer, as a real address-bar typo does
        for _ in range(rng.randint(5, 9)):
            t += rng.uniform(1, 8)
            reqs.append(_req(t, ip, f"/{_typo(rng)}", 404, _nbytes(rng, 404)))
    elif kind == "forgot_password":
        for _ in range(rng.randint(5, 8)):
            t += rng.uniform(2, 15)
            reqs.append(_req(t, ip, "/login", 401, _nbytes(rng, 401),
                             referer=base + "/login", method="POST"))
    elif kind == "broken_links":
        for _ in range(rng.randint(3, 6)):
            t += rng.uniform(1, 6)
            reqs.append(_req(t, ip, f"/old/{_typo(rng)}", 404, _nbytes(rng, 404), referer=home_url))
    else:
        for _ in range(rng.randint(2, 5)):
            t += rng.uniform(3, 20)
            p = rng.choice(_PAGES)
            reqs.append(_req(t, ip, p, 200, _nbytes(rng, 200), referer=home_url))
    return reqs


def _typo(rng: random.Random) -> str:
    return "".join(rng.choice("abcdefghijklmnop") for _ in range(rng.randint(4, 9)))


def synth_confused(site: str, n: int, seed: int) -> list[list[Request]]:
    rng = random.Random(seed)
    return [_session(rng, ip=f"10.9.{seed}.{i + 1}", site=site) for i in range(n)]


def capture_browsing(person_id: str, log_path: str | Path,
                     out_dir: str | Path = "captures/humans") -> Path:
    """Slice the proxy log for a person's manual browsing (X-Run-Id = person_id).

    Real browsing is the only ``real_user`` test data; sessions are kept per
    person so a test person never appears in training.
    """
    from .classic import filter_run_id

    reqs = filter_run_id(Path(log_path), person_id)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    dest = out / f"{person_id}.log"
    # re-label as human (filter_run_id tags bot by default)
    lines = [
        f"{r.ts}\t{r.method}\t{r.path}\t{r.status}\t{r.referer or '-'}\t{r.user_agent}"
        for r in reqs
    ]
    dest.write_text("\n".join(lines))
    return dest
