#!/usr/bin/env python3
"""Build the password-protected DEMO page (sample data only, nothing connects to Vendasta).

Usage:   DEMO_PASSWORD='your long password' python3 demo/build_demo.py OUTPUT_DIR
The password is read from the environment and is never written to any file. The output page is the
real screens plus an in-browser fake, AES-256-GCM encrypted with a key derived from the password
(PBKDF2-SHA256, 600,000 rounds). Without the password the page shows only a password box.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

HERE = Path(__file__).resolve().parent
PAGE = HERE.parent / "vsocial" / "ui_page.html"
ROUNDS = 600_000

BANNER_CARD = """<section id="tab-setup"><div class="card"><h2>Demo version <span class="badge b-warn">sample data only</span></h2>
<p class="sub">This is a try-out copy of the real tool. Nothing here connects to Vendasta, saves anything after you close the tab, or accepts a real key (do not try). Clients start with every feature switched on so you can click through everything. In the real tool they start OFF and only a reviewed change turns them on. For the key step, pick any small harmless file.</p></div>"""

GATE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow, noarchive, nosnippet">
<meta name="referrer" content="no-referrer"><title>Private</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f6f7f9;font:15px/1.5 system-ui,sans-serif;color:#1c2333}
form{background:#fff;border:1px solid #e1e5ec;border-radius:12px;padding:28px;width:min(92vw,360px)}
h1{font-size:18px;margin:0 0 6px}p{margin:0 0 14px;color:#5d6678;font-size:14px}
input{width:100%;padding:10px 12px;border:1px solid #e1e5ec;border-radius:8px;font:inherit;box-sizing:border-box}
button{margin-top:12px;width:100%;background:#3b4fd8;color:#fff;border:0;border-radius:8px;padding:10px;font:inherit;font-weight:600;cursor:pointer}
button:disabled{opacity:.5}#e{color:#b42318;font-size:14px;min-height:20px;margin-top:8px}</style></head>
<body><form id="f"><h1>Private page</h1><p>Enter the password you were given.</p>
<input type="password" id="p" autocomplete="current-password" autofocus aria-label="Password">
<button id="b" type="submit">Open</button><div id="e" role="alert"></div></form>
<script>
const D=__DATA__;
const b64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
document.getElementById("f").addEventListener("submit",async ev=>{
  ev.preventDefault();const btn=document.getElementById("b"),err=document.getElementById("e");
  btn.disabled=true;err.textContent="Checking...";
  try{
    const base=await crypto.subtle.importKey("raw",new TextEncoder().encode(document.getElementById("p").value),"PBKDF2",false,["deriveKey"]);
    const key=await crypto.subtle.deriveKey({name:"PBKDF2",salt:b64(D.salt),iterations:D.rounds,hash:"SHA-256"},base,{name:"AES-GCM",length:256},false,["decrypt"]);
    const plain=await crypto.subtle.decrypt({name:"AES-GCM",iv:b64(D.iv)},key,b64(D.ct));
    const html=new TextDecoder().decode(plain);
    document.open();document.write(html);document.close();
  }catch(e){err.textContent="Wrong password.";btn.disabled=false;}
});
</script></body></html>
"""


def build_inner() -> str:
    html = PAGE.read_text(encoding="utf-8")
    shim = (HERE / "demo_shim.js").read_text(encoding="utf-8")
    html = html.replace("__NONCE__", "demo").replace("__TOKEN__", "demo")
    anchor = '<script nonce="demo">\n"use strict";'
    assert anchor in html, "page layout changed"
    html = html.replace(anchor, f"<script>\n{shim}\n</script>\n" + anchor, 1)
    assert '<section id="tab-setup">' in html
    html = html.replace('<section id="tab-setup">', BANNER_CARD, 1)
    html = html.replace('<span class="tag" id="ver"></span>', '<span class="tag" id="ver"></span><span class="badge b-warn">DEMO</span>', 1)
    old = 'x.startsWith("https://")'
    assert old in html
    html = html.replace(old, 'x.startsWith("https://") || x.startsWith("data:image/")', 1)  # demo shows its sample image
    old = "\" and found in Vendasta's list\""
    assert old in html
    html = html.replace(old, "\" (demo: nothing was really sent)\"")
    old = "\" and found in Vendasta's list.\""
    assert old in html
    html = html.replace(old, "\" (demo: nothing was really sent).\"")  # keep the demo honest
    html = html.replace("<title>Social Posting</title>", '<title>Social Posting (demo)</title>\n<meta name="robots" content="noindex, nofollow, noarchive">', 1)
    return html


def encrypt(plain: str, password: str) -> dict:
    salt, iv = secrets.token_bytes(16), secrets.token_bytes(12)
    key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ROUNDS).derive(password.encode())
    ct = AESGCM(key).encrypt(iv, plain.encode(), None)
    e = lambda b: base64.b64encode(b).decode()  # noqa: E731
    return {"salt": e(salt), "iv": e(iv), "ct": e(ct), "rounds": ROUNDS}


def main() -> int:
    password = os.environ.get("DEMO_PASSWORD", "")
    if len(password) < 12:
        print("Set DEMO_PASSWORD (at least 12 characters) in the environment.", file=sys.stderr)
        return 2
    if len(sys.argv) != 2:
        print("Usage: DEMO_PASSWORD=... build_demo.py OUTPUT_DIR", file=sys.stderr)
        return 2
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    (out / "index.html").write_text(GATE.replace("__DATA__", json.dumps(encrypt(build_inner(), password))), encoding="utf-8")
    (out / "robots.txt").write_text("User-agent: *\nDisallow: /\n", encoding="utf-8")
    (out / ".nojekyll").write_text("", encoding="utf-8")
    print(f"Built {out}/index.html (encrypted). The password was not saved anywhere.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
