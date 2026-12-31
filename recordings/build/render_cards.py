#!/usr/bin/env python3
"""Render intro.png, outro.png and a transparent overlay.png (logo chip +
'Created by Prasad Vittaldev' watermark) at 1280x720 with Playwright.

Output dir: argv[1], else $WORK, else '.'. Requires a Python with Playwright
and its Chromium installed (see build/README.md).
"""
import base64
import os
import sys
from pathlib import Path
from playwright.sync_api import sync_playwright

OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(os.environ.get("WORK", "."))
OUT.mkdir(parents=True, exist_ok=True)
REPO = Path(__file__).resolve().parents[2]
LOGO = Path(os.environ.get("LOGO", REPO / "assets" / "logo.png"))
logo_b64 = base64.b64encode(LOGO.read_bytes()).decode()
LOGO_URL = f"data:image/png;base64,{logo_b64}"

BG = "#161920"          # exact agg github-dark terminal background
CRED = "Created by Prasad Vittaldev"

BASE_CSS = f"""
  *{{margin:0;padding:0;box-sizing:border-box;
     font-family:'DejaVu Sans','Liberation Sans',sans-serif}}
  html,body{{width:1280px;height:720px;overflow:hidden}}
  .chip{{background:#fff;border-radius:18px;
     box-shadow:0 10px 40px rgba(0,0,0,.45);display:inline-block}}
  .cred{{position:fixed;right:34px;bottom:26px;color:#8b98b8;
     font-size:20px;letter-spacing:.3px}}
  .cred b{{color:#aab6d0;font-weight:600}}
"""

INTRO = f"""<!doctype html><html><head><style>{BASE_CSS}
  body{{background:{BG};display:flex;flex-direction:column;
        align-items:center;justify-content:center;gap:34px}}
  .chip{{padding:30px 54px}}
  .chip img{{width:820px;display:block}}
  .tag{{color:#dce4f2;font-size:31px;font-weight:600}}
  .sub{{color:#8b98b8;font-size:20px;letter-spacing:.4px}}
  .acc{{color:#4ea1ff}}
</style></head><body>
  <div class="chip"><img src="{LOGO_URL}"></div>
  <div class="tag">Log-based scanner &amp; bot detection for <span class="acc">nginx</span></div>
  <div class="sub">detect &middot; alert &middot; ban &mdash; one command on your access log</div>
  <div class="cred">{CRED}</div>
</body></html>"""

OUTRO = f"""<!doctype html><html><head><style>{BASE_CSS}
  body{{background:{BG};display:flex;flex-direction:column;
        align-items:center;justify-content:center;gap:28px}}
  .chip{{padding:26px 46px}}
  .chip img{{width:560px;display:block}}
  .tag{{color:#dce4f2;font-size:30px;font-weight:600}}
  .url{{color:#4ea1ff;font-size:24px;font-weight:600}}
  .sub{{color:#8b98b8;font-size:17px}}
</style></head><body>
  <div class="chip"><img src="{LOGO_URL}"></div>
  <div class="tag">Harden your nginx against recon &amp; scanning</div>
  <div class="url">github.com/prasadvittaldev/AntiArtex</div>
  <div class="sub">Access log only &mdash; no request bodies, no inline code</div>
  <div class="cred">{CRED}</div>
</body></html>"""

OVERLAY = f"""<!doctype html><html><head><style>{BASE_CSS}
  body{{background:transparent}}
  .strip{{position:fixed;left:26px;top:20px}}
  .chip{{padding:9px 16px;border-radius:12px}}
  .chip img{{height:34px;display:block}}
  .cred{{text-shadow:0 1px 4px rgba(0,0,0,.6)}}
</style></head><body>
  <div class="strip"><div class="chip"><img src="{LOGO_URL}"></div></div>
  <div class="cred">{CRED}</div>
</body></html>"""


with sync_playwright() as p:
    try:
        b = p.chromium.launch(headless=True)
    except Exception:
        b = p.chromium.launch(headless=True, channel="chrome")
    for name, html, transparent in [
        ("intro", INTRO, False),
        ("outro", OUTRO, False),
        ("overlay", OVERLAY, True),
    ]:
        pg = b.new_page(viewport={"width": 1280, "height": 720})
        pg.set_content(html, wait_until="load")
        pg.wait_for_timeout(150)
        pg.screenshot(path=str(OUT / f"{name}.png"), omit_background=transparent)
        pg.close()
    b.close()
print("cards rendered:", OUT)
