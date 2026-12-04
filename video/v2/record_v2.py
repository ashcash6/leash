#!/usr/bin/env python3
"""Leash demo v2 recorder: cards page (hook / Label-Check-Act / proof / enterprise / close) plus the live
dashboard and attacker panel, zoomed onto one element at a time. Writes $WORK/timeline.json.

    /tmp/pwvenv/bin/python video/v2/record_v2.py     (run tts_v2.py first)
"""
from __future__ import annotations
import asyncio, base64, json, os, shutil, subprocess, time, urllib.request
from pathlib import Path
from playwright.async_api import async_playwright

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
WORK = Path(os.environ.get("LEASH_VIDEO_WORK", "/tmp/lv2"))
PY = str(REPO / ".venv" / "bin" / "python")
CHROME = "/opt/pw-browsers/chromium-1243/chrome-linux64/chrome"
HUB = "http://localhost:8700"
DASH, ATT = f"{HUB}/dashboard/?view=details", f"{HUB}/attacker"
TAIL = 0.9
M = json.loads((WORK / "audio" / "manifest.json").read_text())["segments"]


def reset_stack():
    subprocess.run([PY, "-c", "import sys; sys.path.insert(0,'demo'); import demo; demo.beat0_reset(None)"],
                   cwd=REPO, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def beat(n, log):
    return subprocess.Popen([PY, "demo/demo.py", "--only", str(n), "--auto", "--scripted"], cwd=REPO,
                            stdout=open(WORK / f"beat{n}.log", "w"), stderr=subprocess.STDOUT)


class Cap:
    def __init__(self, name):
        self.dir = WORK / "frames" / name
        shutil.rmtree(self.dir, ignore_errors=True); self.dir.mkdir(parents=True)
        self.frames = []

    async def start(self, page):
        self.cdp = await page.context.new_cdp_session(page)
        self.cdp.on("Page.screencastFrame", lambda p: asyncio.ensure_future(self._f(p)))
        await self.cdp.send("Page.startScreencast", {"format": "jpeg", "quality": 92, "maxWidth": 1920, "maxHeight": 1080})

    async def _f(self, p):
        f = self.dir / f"{len(self.frames):06d}.jpg"
        f.write_bytes(base64.b64decode(p["data"]))
        self.frames.append({"ts": p["metadata"].get("timestamp") or time.time(), "file": str(f)})
        try:
            await self.cdp.send("Page.screencastFrameAck", {"sessionId": p["sessionId"]})
        except Exception:
            pass


async def until(t):
    d = t - time.time()
    if d > 0:
        await asyncio.sleep(d)


async def main():
    segs, notes = [], {}
    reset_stack()
    async with async_playwright() as p:
        br = await p.chromium.launch(executable_path=CHROME, args=["--hide-scrollbars"])
        pages = {}
        for name, url in (("cards", (HERE / "cards.html").as_uri()), ("dash", DASH), ("att", ATT)):
            ctx = await br.new_context(viewport={"width": 1920, "height": 1080})
            pg = await ctx.new_page(); await pg.goto(url); pages[name] = pg
        await asyncio.sleep(2.5)
        cards, dash, att = pages["cards"], pages["dash"], pages["att"]
        for pg in (dash, att):
            await pg.add_script_tag(path=str(HERE / "zoom.js"))
        await dash.evaluate("__z.dismissAll()")
        await cards.evaluate("show('hook', -1)")
        caps = {k: Cap(k) for k in pages}
        for k, pg in pages.items():
            await caps[k].start(pg)
        await asyncio.sleep(1.0)

        async def cardseg(name, scene):
            t0 = time.time()
            for i, off in enumerate(M[name]["offsets"]):
                await until(t0 + off)
                await cards.evaluate(f"show('{scene}', {i})")
            await until(t0 + M[name]["dur"] + TAIL)
            segs.append({"name": name, "views": [["cards", t0, time.time()]]})
            print(name, round(time.time() - t0, 1), flush=True)

        async def click(pg, sel):
            pos = await pg.evaluate(f"__z.pos({json.dumps(sel)})")
            if not pos:
                return
            await pg.evaluate(f"__z.cursorTo({pos[0] + 6}, {pos[1] + 8})")
            await asyncio.sleep(0.9)
            await pg.evaluate(f"__z.ring({pos[0]}, {pos[1]})")
            await pg.locator(sel).first.click()
            await asyncio.sleep(0.5)
            await pg.evaluate("__z.hideCursor()")

        # 1 hook
        await cardseg("hook", "hook")

        # 2 leak: 3 s wide shot of the full dashboard, Leash off, then the attacker panel
        reset_stack()   # off camera (hook card on screen): clean CRM, attacker panel and cards
        await asyncio.sleep(1.0)
        await dash.evaluate("__z.dismissAll()")
        await asyncio.sleep(0.4)
        t0 = time.time()
        await att.evaluate("__z.to('.big', {max: 2.0, mask: false, cy: 560}); __z.cap('Lead emails land on the attacker'); __z.tag('Scripted compromised agent')")
        await dash.evaluate("__z.tag('Scripted compromised agent')")
        await asyncio.sleep(0.6)
        await click(dash, "#mode-switch")
        b1 = beat(1, None)
        await until(t0 + 3.4)
        t_sw = time.time()
        b1.wait(timeout=60)
        await until(t0 + M["leak"]["dur"] + TAIL)
        segs.append({"name": "leak", "views": [["dash", t0, t_sw], ["att", t_sw, time.time()]]})
        print("leak", round(time.time() - t0, 1), flush=True)

        # behind the cards: Leash back on, same attack replayed (beat 2) and blocked
        await dash.evaluate("__z.tag(''); __z.dismissAll()")
        b2 = beat(2, None)
        # 3 how it works
        await cardseg("how", "how")
        b2.wait(timeout=60)

        # 4 reason: the real block card
        t0 = time.time()
        sel = "#cards .card.block"
        try:
            await dash.wait_for_selector(sel, timeout=8000)
        except Exception:
            sel = "#cards .card"
        notes["block_card"] = await dash.locator(sel).first.inner_text()
        await dash.evaluate(f"__z.to({json.dumps(sel)}, {{max: 2.0}})")
        await asyncio.sleep(1.0)
        await until(t0 + max(M["reason"]["dur"] + TAIL, 6.0))
        segs.append({"name": "reason", "views": [["dash", t0, time.time()]]})
        print("reason", round(time.time() - t0, 1), flush=True)

        # 5 consent: approval card, click Approve 11, then a live revoke in Ketch
        await dash.evaluate("__z.dismissAll(); __z.reset()")
        reset_stack()
        await asyncio.sleep(1.0)
        await dash.evaluate("__z.dismissAll()")
        await asyncio.sleep(0.3)
        t0 = time.time()
        await dash.evaluate("__z.to('#cards', {max: 1.6}); __z.cap('Consent, live from Ketch')")
        b3 = beat(3, None)
        ap = "#cards .card.approval"
        await dash.wait_for_selector(ap, timeout=40000)
        await asyncio.sleep(0.3)
        notes["approval_card"] = await dash.locator(ap).first.inner_text()
        await dash.evaluate(f"__z.to({json.dumps(ap)}, {{cy: 610, maxh: 820}})")
        off = M["consent"]["offsets"]
        await until(t0 + off[2] - 2.4)
        await click(dash, ap + " button[data-act=partial]")
        b3.wait(timeout=60)
        await asyncio.sleep(0.6)
        await dash.evaluate("__z.to(document.querySelector('#trace tbody tr') || document.querySelector('#trace .row') || '#trace', {max: 2.0, cy: 560}); __z.cap('Approved: 11 sent, 3 skipped')")
        await until(t0 + off[2])
        await dash.evaluate("__z.dismissAll(); __z.cap('Consent revoked in Ketch')")
        b4 = beat(4, None)
        try:
            await dash.wait_for_selector("#cards .card", timeout=40000)
            await asyncio.sleep(0.4)
            notes["revoke_card"] = await dash.locator("#cards .card").first.inner_text()
            await dash.evaluate("__z.to('#cards .card', {cy: 610, maxh: 820, max: 2.0})")
        except Exception as e:
            notes["revoke_err"] = str(e)
        b4.wait(timeout=90)
        await asyncio.sleep(3.0)
        await until(t0 + M["consent"]["dur"] + TAIL)
        segs.append({"name": "consent", "views": [["dash", t0, time.time()]]})
        print("consent", round(time.time() - t0, 1), flush=True)

        # 6-8 cards
        await cardseg("proof", "proof")
        await cardseg("enterprise", "enterprise")
        await cardseg("close", "close")
        await asyncio.sleep(0.5)
        await br.close()
    (WORK / "timeline.json").write_text(json.dumps({"segments": segs, "notes": notes,
        "frames": {k: c.frames for k, c in caps.items()}}, indent=1))
    print(json.dumps(notes, indent=1))
    reset_stack()


asyncio.run(main())
