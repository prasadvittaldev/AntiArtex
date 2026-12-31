"""Scripted evasive scanner for the isolated lab. Stdlib only; runs inside a
python container on labnet, one thread per run. Four levels, each adding to
the last, so we can see where detection breaks:

  spoof   browser UA + plausible referer, full speed, all probes
  slow    + 1-8 s random delays
  blend   + real pages with their assets, about 40% probes
  stealth + 2-20 s pauses, about 12% probes, mostly pages that exist

``benign`` is the control: same client, same site, same pacing as blend, no
probes. A model that flags it has learned the lab, not the attack.
``clumsy`` is the hard control: benign, plus about 10% typos, stale links and
missing icons. It is the closest harmless neighbour of stealth.
"""
import http.client
import random
import sys
import threading
import time
import urllib.parse

HOST = "proxy"
UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
]
J, D, W = "/juice/", "/dvwa/", "/wp/"
PAGES = {  # page -> assets a browser would load with it
    J: [J + a for a in ("styles.css", "runtime.js", "polyfills.js", "vendor.js", "main.js",
                        "assets/public/images/JuiceShop_Logo.png")],
    J + "rest/products/search?q=apple": [], J + "api/Products/1": [], J + "api/Quantitys/": [],
    J + "rest/user/whoami": [], D + "login.php": [D + "dvwa/css/login.css", D + "dvwa/images/login_logo.png"],
    D + "about.php": [], D + "instructions.php": [],
    W + "wp-admin/install.php": [W + "wp-includes/css/dashicons.min.css"], W + "readme.html": [],
}
BROKEN = [D + p for p in ("abuot.php", "instructons.php", "logn.php", "help.php", "news/2023/update.html",
                          "docs/guide.pdf", "contact", "old/index.html", "images/banner.png")]
BROKEN += ["/apple-touch-icon.png", "/apple-touch-icon-precomposed.png", "/favicon.ico", "/abuot", "/contcat"]
DELAY = {"spoof": (0, 0), "slow": (1, 8), "blend": (1, 8), "stealth": (2, 20), "benign": (1, 8), "clumsy": (1, 8)}
LEVELS = ("spoof", "slow", "blend", "stealth")
PROBE = {"spoof": 1.0, "slow": 1.0, "blend": 0.4, "stealth": 0.12, "benign": 0.0, "clumsy": 0.10}


def get(run_id, ua, path, ref):
    c = http.client.HTTPConnection(HOST, timeout=10)
    try:
        c.request("GET", path, headers={"User-Agent": ua, "X-Run-Id": run_id,
                                        **({"Referer": f"http://{HOST}{ref}"} if ref else {})})
        c.getresponse().read()
    except OSError as e:
        print(run_id, path, e, file=sys.stderr)
    finally:
        c.close()


def session(level, i, words, tag):
    rng = random.Random(f"{tag}{i}")
    rid, ua, ref, seen = f"ev_{tag}_{i:03d}", rng.choice(UAS), None, set()
    time.sleep(rng.uniform(0, 10))
    for _ in range(rng.randint(25, 45)):
        if rng.random() < PROBE[level]:
            path = rng.choice(BROKEN) if level == "clumsy" else rng.choice(["/", D]) + rng.choice(words)
            get(rid, ua, path, ref or "/")
        else:
            page = rng.choice(list(PAGES))
            get(rid, ua, page, ref)
            for a in PAGES[page]:
                if a not in seen:  # browser cache
                    seen.add(a)
                    get(rid, ua, a, page)
            ref = page
        time.sleep(rng.uniform(*DELAY[level]))


if __name__ == "__main__":
    # evasive_client.py WORDLIST RUNS [level[:tag] ...]
    words = [urllib.parse.quote(w.strip().lstrip("/"), safe="/%?=&+.~") for w in open(sys.argv[1]) if w.strip()]
    ts = [threading.Thread(target=session, args=(lv.split(":")[0], i, words, lv.split(":")[-1]))
          for lv in (sys.argv[3:] or LEVELS) for i in range(int(sys.argv[2]))]
    [t.start() for t in ts]
    [t.join() for t in ts]
    print("done", len(ts))
