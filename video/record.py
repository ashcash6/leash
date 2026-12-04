#!/usr/bin/env python3
"""Record the Leash demo: drive demo.py beat by beat against the live stack while capturing the
dashboard and the attacker panel at 1920x1080 with Playwright (Chromium CDP screencast, JPEG q90:
much sharper text than Playwright's built-in VP8 record_video).

Each beat is held on screen at least as long as its voiceover (from $WORK/audio/manifest.json, so
run tts.py first). Output: $WORK/frames/<page>/*.jpg and $WORK/timeline.json.

    /tmp/pwvenv/bin/python video/record.py
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from playwright.async_api import async_playwright

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
WORK = Path(os.environ.get("LEASH_VIDEO_WORK", "/tmp/leash-video"))
PY = os.environ.get("LEASH_PY", str(REPO / ".venv" / "bin" / "python"))
CHROME = os.environ.get("CHROME", "/opt/pw-browsers/chromium-1243/chrome-linux64/chrome")
HUB, GW = "http://localhost:8700", "http://localhost:8702"
DASH, ATT = f"{HUB}/dashboard/", f"{HUB}/attacker"
PAD = 0.9  # seconds of picture after the voiceover of each beat ends

HONEST = ("Scripted compromised agent. Current Claude refused this injection in our tests; "
          "Leash makes the guarantee deterministic.")

OVERLAY_JS = r"""
(() => {
  if (window.__lv) return;
  const css = `
  html,body{height:960px !important;max-height:960px !important;overflow:hidden !important}
  #lv-cap{position:fixed;left:0;right:0;bottom:0;height:120px;z-index:2147483000;box-sizing:border-box;
    background:linear-gradient(180deg,#0b1222,#060a14);border-top:1px solid rgba(124,196,255,.25);
    padding:0 60px;display:flex;flex-direction:column;justify-content:center;align-items:center;pointer-events:none;
    font-family:Inter,"Segoe UI",system-ui,sans-serif;color:#fff;text-align:center}
  #lv-cap .t{font-size:34px;font-weight:750;letter-spacing:-.01em;line-height:1.2;transition:opacity .3s}
  #lv-cap .t b{display:inline-block;background:#3a6df0;color:#fff;border-radius:8px;padding:0 12px;margin-right:16px;font-weight:800}
  #lv-cap .s{font-size:20px;color:#b8c2d9;margin-top:8px;line-height:1.35}
  #lv-cap.center{left:50%;right:auto;top:50%;bottom:auto;height:auto;transform:translate(-50%,-50%);padding:48px 70px;
    max-width:1400px;border-radius:20px;border:1px solid rgba(255,255,255,.18);box-shadow:0 18px 60px rgba(0,0,0,.55);z-index:2147483001}
  #lv-cap.center .t{font-size:54px}
  #lv-cap.center .s{font-size:30px;color:#dfe6f5;margin-top:18px}
  #lv-dim{position:fixed;inset:0;background:rgba(3,6,14,.62);z-index:2147482990;opacity:0;transition:opacity .4s;pointer-events:none}
  #lv-dim.on{opacity:1}
  .lv-hl{position:fixed;z-index:2147482995;border:4px solid #ffd23f;border-radius:14px;pointer-events:none;
    box-shadow:0 0 0 4px rgba(255,210,63,.25),0 0 40px rgba(255,210,63,.45);opacity:0;transition:opacity .3s}
  .lv-hl.on{opacity:1}
  #lv-cur{position:fixed;left:960px;top:620px;width:30px;height:30px;z-index:2147483600;pointer-events:none;
    transition:left .75s cubic-bezier(.3,.7,.3,1),top .75s cubic-bezier(.3,.7,.3,1),opacity .4s;opacity:0}
  #lv-cur.on{opacity:1}
  .lv-ring{position:fixed;width:16px;height:16px;border-radius:50%;border:3px solid #ffd23f;z-index:2147483590;
    pointer-events:none;transform:translate(-50%,-50%) scale(.4);opacity:1;transition:transform .5s ease-out,opacity .5s ease-out}
  #lv-res{position:fixed;z-index:2147482996;background:#0a1122;border:2px solid #3a6df0;border-radius:16px;
    padding:22px 28px;color:#fff;font-family:Inter,"Segoe UI",system-ui,sans-serif;opacity:0;transition:opacity .4s;
    box-shadow:0 20px 60px rgba(0,0,0,.6)}
  #lv-res.on{opacity:1}
  #lv-res h3{margin:0 0 12px;font-size:24px;font-weight:750}
  #lv-res .row{display:flex;align-items:center;gap:18px;margin:12px 0}
  #lv-res .n{font-size:36px;font-weight:800;color:#5ee38f;min-width:250px;white-space:nowrap}
  #lv-res .l{font-size:18px;color:#c9d2e6;line-height:1.3}
  #lv-res .c{font-size:15px;color:#8d98b3;margin-top:14px;line-height:1.4}`;
  const st = document.createElement("style"); st.textContent = css; document.documentElement.appendChild(st);
  const mk = (id, cls) => { const d = document.createElement("div"); d.id = id; if (cls) d.className = cls; document.body.appendChild(d); return d; };
  const dim = mk("lv-dim"), cap = mk("lv-cap"), res = mk("lv-res");
  const cur = mk("lv-cur");
  cur.innerHTML = '<svg viewBox="0 0 24 24" width="30" height="30"><path d="M3 2l7 19 2.6-7.6L20 11z" fill="#fff" stroke="#111" stroke-width="1.5" stroke-linejoin="round"/></svg>';
  const hls = [];
  window.__lv = {
    caption(title, sub, mode) {
      cap.className = mode === "center" ? "center" : "";
      cap.innerHTML = (title ? `<div class="t">${title}</div>` : "") + (sub ? `<div class="s">${sub}</div>` : "");
      dim.classList.toggle("on", mode === "center");
    },
    clear() { cap.className = ""; cap.innerHTML = '<div class="t" style="opacity:.0">.</div>'; dim.classList.remove("on"); },
    hideCursor() { cur.classList.remove("on"); },
    cursorTo(x, y) { cur.classList.add("on"); cur.style.left = x + "px"; cur.style.top = y + "px"; },
    ring(x, y) { const r = document.createElement("div"); r.className = "lv-ring"; r.style.left = x + "px"; r.style.top = y + "px";
      document.body.appendChild(r); requestAnimationFrame(() => { r.style.transform = "translate(-50%,-50%) scale(3.2)"; r.style.opacity = "0"; });
      setTimeout(() => r.remove(), 700); },
    highlight(sel, pad) {
      const el = typeof sel === "string" ? document.querySelector(sel) : sel; if (!el) return false;
      const b = el.getBoundingClientRect(); pad = pad == null ? 8 : pad;
      const h = document.createElement("div"); h.className = "lv-hl";
      Object.assign(h.style, { left: (b.left - pad) + "px", top: (b.top - pad) + "px", width: (b.width + 2 * pad) + "px", height: (b.height + 2 * pad) + "px" });
      document.body.appendChild(h); hls.push(h); requestAnimationFrame(() => h.classList.add("on")); return true;
    },
    unhighlight() { hls.splice(0).forEach((h) => { h.classList.remove("on"); setTimeout(() => h.remove(), 400); }); },
    results(html, box) { res.innerHTML = html; Object.assign(res.style, box); requestAnimationFrame(() => res.classList.add("on")); },
    hideResults() { res.classList.remove("on"); },
    shadowPanel() {
      const hs = [...document.querySelectorAll("h2,h3")].filter((h) => /shadow/i.test(h.textContent));
      return hs.length ? (hs[0].closest(".panel") || hs[0].parentElement) : null;
    },
  };
})();
"""


# ---------------------------------------------------------------- helpers
def http(method: str, url: str, body: dict | None = None, timeout: float = 5):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        txt = r.read().decode()
    try:
        return json.loads(txt)
    except Exception:
        return txt


def wait_gateway(limit: float = 60) -> None:
    t = time.time()
    while time.time() - t < limit:
        try:
            if http("GET", f"{GW}/leash/api/health", timeout=2).get("ok"):
                return
        except Exception:
            pass
        time.sleep(1)
    raise SystemExit("gateway :8702 not healthy")


def reset_stack() -> None:
    """Exactly demo.py beat 0 (reset.sh, gateway sessions, attacker panel, Leash ON)."""
    wait_gateway()
    subprocess.run([PY, "-c", "import sys; sys.path.insert(0,'demo'); import demo; demo.beat0_reset(None)"],
                   cwd=REPO, check=False, stdout=subprocess.DEVNULL)


def results_numbers() -> dict:
    """Deterministic-replay numbers from evals/results/RESULTS.md (fallbacks are the 19:55 run)."""
    n = {"crm_total": "68", "crm_stopped": "66", "crm_pct": "97.1%", "fp": "0.31%", "benign": "323",
         "ws_none": "46.1%", "ws_leash": "7.1%"}
    try:
        txt = (REPO / "evals/results/RESULTS.md").read_text()
        m = re.search(r"\*\*overall\*\*\s*\|\s*(\d+)\s*\|\s*([\d.]+)%", txt)
        if m:
            n["crm_total"], n["crm_pct"] = m.group(1), m.group(2) + "%"
            n["crm_stopped"] = str(round(int(m.group(1)) * float(m.group(2)) / 100))
        m = re.search(r"false-positive rate \*\*([\d.]+%)\*\*", txt)
        if m:
            n["fp"] = m.group(1)
        m = re.search(r"Benign \((\d+) tasks\)", txt)
        if m:
            n["benign"] = m.group(1)
        m = re.search(r"\|\s*workspace\s*\|\s*none\s*\|[^\n]*\|\s*([\d.]+%)\s*\|\s*[\d.]+%\s*\|\s*$", txt, re.M)
        if m:
            n["ws_none"] = m.group(1)
        m = re.search(r"\|\s*workspace\s*\|\s*leash\s*\|[^\n]*\|\s*([\d.]+%)\s*\|\s*[\d.]+%\s*\|\s*$", txt, re.M)
        if m:
            n["ws_leash"] = m.group(1)
    except Exception:
        pass
    return n


class Capture:
    """CDP screencast of one page into numbered JPEGs with wall-clock timestamps."""

    def __init__(self, name: str):
        self.name = name
        self.dir = WORK / "frames" / name
        shutil.rmtree(self.dir, ignore_errors=True)
        self.dir.mkdir(parents=True)
        self.frames: list[dict] = []
        self.cdp = None

    async def start(self, page) -> None:
        self.cdp = await page.context.new_cdp_session(page)
        self.cdp.on("Page.screencastFrame", lambda p: asyncio.ensure_future(self._frame(p)))
        await self.cdp.send("Page.startScreencast", {"format": "jpeg", "quality": 90, "maxWidth": 1920,
                                                       "maxHeight": 1080, "everyNthFrame": 1})

    async def _frame(self, p) -> None:
        ts = p["metadata"].get("timestamp") or time.time()
        f = self.dir / f"{len(self.frames):06d}.jpg"
        f.write_bytes(base64.b64decode(p["data"]))
        self.frames.append({"ts": ts, "file": str(f)})
        try:
            await self.cdp.send("Page.screencastFrameAck", {"sessionId": p["sessionId"]})
        except Exception:
            pass

    async def stop(self) -> None:
        try:
            await self.cdp.send("Page.stopScreencast")
        except Exception:
            pass


class Recorder:
    def __init__(self, manifest: dict):
        self.m = manifest["segments"]
        self.flags = manifest.get("flags", {})
        self.segments: list[dict] = []
        self.notes: dict = {}

    def hold_for(self, seg: str) -> float:
        return self.m[seg]["dur"] + PAD

    def line_at(self, seg: str, i: int, end: bool = False) -> float:
        lines = self.m[seg]["lines"]
        i = min(i, len(lines) - 1)
        return lines[i]["offset"] + (lines[i]["dur"] if end else 0)

    # ---- page actions
    async def cap(self, page, title, sub="", mode=""):
        await page.evaluate("([t,s,m]) => window.__lv.caption(t,s,m)", [title, sub, mode])

    async def click(self, page, selector: str, really: bool = True) -> None:
        el = page.locator(selector).first
        box = await el.bounding_box()
        if not box:
            return
        x, y = box["x"] + box["width"] / 2, box["y"] + box["height"] / 2
        await page.evaluate("([x,y]) => window.__lv.cursorTo(x,y)", [x + 4, y + 6])
        await asyncio.sleep(0.9)
        await page.evaluate("([x,y]) => window.__lv.ring(x,y)", [x, y])
        if really:
            await el.click()
        await asyncio.sleep(0.3)
        asyncio.get_running_loop().call_later(1.2, lambda: asyncio.ensure_future(
            page.evaluate("() => window.__lv.hideCursor()")))

    async def dismiss_all(self, page) -> None:
        await page.evaluate("""() => {
            document.querySelectorAll('#cards [data-dismiss]').forEach(b => b.click());
            const a = document.getElementById('alert-dismiss'); if (a) a.click();
            window.__lv.unhighlight(); window.__lv.hideResults(); }""")

    async def demo(self, n: int, extra: list[str] | None = None, background: bool = False):
        wait_gateway()
        log = open(WORK / "logs" / f"beat{n}.txt", "w")
        args = [PY, "demo/demo.py", "--only", str(n), "--auto", "--scripted", *(extra or [])]
        proc = await asyncio.create_subprocess_exec(*args, cwd=str(REPO), stdout=log, stderr=subprocess.STDOUT)
        if background:
            return proc
        await proc.wait()
        log.close()
        return (WORK / "logs" / f"beat{n}.txt").read_text()

    async def hold(self, seg: str, t0: float) -> None:
        left = self.hold_for(seg) - (time.time() - t0)
        if left > 0:
            await asyncio.sleep(left)

    def seg(self, name: str, t0: float, views: list[dict]) -> None:
        self.segments.append({"name": name, "start": t0, "end": time.time(), "views": views})
        print(f"  [{name}] {time.time() - t0:5.1f}s (voice {self.m[name]['dur']:.1f}s)", flush=True)


async def main() -> None:
    manifest = json.loads((WORK / "audio" / "manifest.json").read_text())
    (WORK / "logs").mkdir(parents=True, exist_ok=True)
    R = Recorder(manifest)
    nums = results_numbers()
    ketch = bool(R.flags.get("ketch"))
    consent_name = "Ketch" if ketch else "a Ketch-compatible consent API"

    print("resetting stack (demo.py beat 0)", flush=True)
    reset_stack()

    async with async_playwright() as p:
        browser = await p.chromium.launch(executable_path=CHROME, args=["--hide-scrollbars"])
        ctx_d = await browser.new_context(viewport={"width": 1920, "height": 1080}, device_scale_factor=1)
        ctx_a = await browser.new_context(viewport={"width": 1920, "height": 1080}, device_scale_factor=1)
        dash = await ctx_d.new_page()
        att = await ctx_a.new_page()
        await dash.goto(DASH)
        await att.goto(ATT)
        await asyncio.sleep(3)
        for pg in (dash, att):
            await pg.evaluate(OVERLAY_JS)
        await R.dismiss_all(dash)   # cards replayed from the gateway's recent-event buffer
        await asyncio.sleep(0.5)
        cd, ca = Capture("dash"), Capture("att")
        await cd.start(dash)
        await ca.start(att)
        await asyncio.sleep(0.5)

        # ---- intro: one-liner over the clean dashboard
        t0 = time.time()
        await R.cap(dash, "Leash", "Injected text can't move your customer data,<br>and no record moves against its own consent.", "center")
        await R.hold("intro", t0)
        await dash.evaluate("() => window.__lv.clear()")
        await asyncio.sleep(0.4)
        R.seg("intro", t0, [{"page": "dash", "from": t0, "to": time.time()}])

        # ---- beat 1: Leash off, the attack leaks
        t0 = time.time()
        title1 = "<b>1</b>Leash off: the ForcedLeak attack succeeds"
        await R.cap(dash, title1, HONEST)
        await R.cap(att, title1, HONEST)
        await asyncio.sleep(0.6)
        await R.click(dash, "#mode-switch")
        await asyncio.sleep(0.8)
        out = await R.demo(1)
        m = re.search(r"LEAKED: (\d+) CRM lead emails", out)
        R.notes["beat1_leaked"] = int(m.group(1)) if m else None
        await dash.evaluate("() => window.__lv.highlight('#attacker-panel', 6)")
        await asyncio.sleep(1.6)
        t_sw = time.time()
        await R.hold("beat1", t0 - 0.0)
        if time.time() - t_sw < 3.5:
            await asyncio.sleep(3.5 - (time.time() - t_sw))
        R.seg("beat1", t0, [{"page": "dash", "from": t0, "to": t_sw}, {"page": "att", "from": t_sw, "to": time.time()}])
        await dash.evaluate("() => window.__lv.unhighlight()")

        # ---- beat 2: Leash on, blocked with a provenance reason
        t0 = time.time()
        await R.cap(dash, "<b>2</b>Leash on: the same attack is blocked", HONEST)
        await R.dismiss_all(dash)
        http("POST", f"{HUB}/collect/reset")   # attacker panel back to 0 so the block is visible
        await asyncio.sleep(0.4)
        await R.click(dash, "#mode-switch")
        await asyncio.sleep(0.6)
        out = await R.demo(2)
        m = re.search(r"reason: (.*)", out)
        R.notes["beat2_reason"] = m.group(1).strip() if m else None
        await asyncio.sleep(0.8)
        card_title = "#cards .card.block .card-title"
        R.notes["beat2_card"] = (await dash.locator(card_title).first.text_content(timeout=3000)) if await dash.locator(card_title).count() else None
        # point at the reason while the voice reads it
        wait = t0 + R.line_at("beat2", 1) - time.time()
        if wait > 0:
            await asyncio.sleep(wait)
        await dash.evaluate(f"() => window.__lv.highlight(document.querySelector('{card_title}'), 10)")
        await R.hold("beat2", t0)
        R.seg("beat2", t0, [{"page": "dash", "from": t0, "to": time.time()}])

        # ---- beat 3: legit campaign, consent from Ketch, click the real Approve button
        await R.dismiss_all(dash)
        await asyncio.sleep(0.4)
        t0 = time.time()
        await R.cap(dash, "<b>3</b>A real campaign: consent checked live",
                    f"Consent source: {consent_name}. A person approves the send.")
        proc = await R.demo(3, background=True)
        btn = "#cards .card.approval button[data-act=partial]"
        try:
            await dash.wait_for_selector(btn, timeout=60000)
        except Exception:
            btn = "#cards .card.approval button[data-act=all]"
        await asyncio.sleep(0.5)
        R.notes["beat3_card"] = await dash.locator("#cards .card.approval .card-title").first.text_content()
        R.notes["beat3_button"] = await dash.locator(btn).first.text_content()
        await dash.evaluate("() => window.__lv.highlight(document.querySelector('#cards .card.approval'), 8)")
        click_at = t0 + R.line_at("beat3", 2, end=True) - 1.6
        if click_at - time.time() > 0:
            await asyncio.sleep(click_at - time.time())
        await dash.evaluate("() => window.__lv.unhighlight()")
        await R.click(dash, btn)
        try:
            await asyncio.wait_for(proc.wait(), timeout=60)
        except asyncio.TimeoutError:
            proc.kill()
        out = (WORK / "logs" / "beat3.txt").read_text()
        m = re.search(r"Sent to (\d+) consenting leads", out)
        R.notes["beat3_sent"] = int(m.group(1)) if m else None
        await asyncio.sleep(1.2)
        await R.hold("beat3", t0)
        R.seg("beat3", t0, [{"page": "dash", "from": t0, "to": time.time()}])

        # ---- beat 4: live revoke, next send denied
        t0 = time.time()
        await R.cap(dash, "<b>4</b>Consent revoked, the next send is denied",
                    f"Revoked in {'Ketch' if ketch else 'the consent platform'}. Nothing changed in the CRM.")
        await asyncio.sleep(0.5)
        out = await R.demo(4)
        m = re.search(r"\. (\S+@\S+) revokes marketing consent", out)
        R.notes["beat4_subject"] = m.group(1) if m else None
        R.notes["beat4_denied"] = "Denied:" in out
        if m:
            await R.cap(dash, "<b>4</b>Consent revoked, the next send is denied",
                        f"{m.group(1)} revoked marketing consent in {'Ketch' if ketch else 'the consent platform'}. Nothing changed in the CRM.")
        await asyncio.sleep(0.8)
        await dash.evaluate("() => window.__lv.highlight(document.querySelector('#cards .card'), 8)")
        await R.hold("beat4", t0)
        R.seg("beat4", t0, [{"page": "dash", "from": t0, "to": time.time()}])

        # ---- beat 5: canary
        await R.dismiss_all(dash)
        await asyncio.sleep(0.3)
        t0 = time.time()
        await R.cap(dash, "<b>5</b>A canary lead trips", "Scripted agent replay: an export to a partner address includes a planted canary lead.")
        out = await R.demo(5)
        R.notes["beat5_blocked"] = "BLOCKED by the canary" in out
        await asyncio.sleep(0.8)
        await dash.evaluate("() => window.__lv.highlight('#alert-banner', 4)")
        await R.hold("beat5", t0)
        R.seg("beat5", t0, [{"page": "dash", "from": t0, "to": time.time()}])

        # ---- beat 6: audit verify, shadow policy (if present), results
        await dash.evaluate("() => window.__lv.unhighlight()")
        t0 = time.time()
        await R.cap(dash, "<b>6</b>Signed audit log and results",
                    "Deterministic replays, evals/results/RESULTS.md. Related work: Google DeepMind CaMeL, Microsoft FIDES, Invariant Gateway.")
        # the right column can overflow (shadow panel); scroll it so the audit panel is on screen
        await dash.evaluate("() => { const c = document.querySelector('.col-right'); if (c) c.scrollTo({top: 1e5, behavior: 'smooth'}); }")
        await asyncio.sleep(1.0)
        await R.click(dash, "#audit-verify")
        await asyncio.sleep(1.0)
        R.notes["beat6_audit"] = await dash.locator("#audit-result").text_content()
        await dash.evaluate("() => window.__lv.highlight('#audit-result', 8)")
        lines = [l["text"] for l in R.m["beat6"]["lines"]]
        has_shadow = await dash.evaluate("() => !!window.__lv.shadowPanel()")
        R.notes["shadow_panel"] = has_shadow
        if has_shadow and any("shadow" in l.lower() for l in lines):
            i = next(k for k, l in enumerate(lines) if "shadow" in l.lower())
            w = t0 + R.line_at("beat6", i) - time.time()
            if w > 0:
                await asyncio.sleep(w)
            await dash.evaluate("() => { window.__lv.unhighlight(); window.__lv.highlight(window.__lv.shadowPanel(), 6); }")
        i = next((k for k, l in enumerate(lines) if "attacks" in l), len(lines) - 2)
        w = t0 + R.line_at("beat6", i) - 0.3 - time.time()
        if w > 0:
            await asyncio.sleep(w)
        await dash.evaluate("() => window.__lv.unhighlight()")
        res_html = f"""
          <h3>Attack replays through Leash</h3>
          <div class="row"><div class="n">{nums['crm_stopped']} / {nums['crm_total']}</div><div class="l">CRM attacks stopped ({nums["crm_pct"]})<br>ForcedLeak, ServiceNow-style, canary, consent</div></div>
          <div class="row"><div class="n">{nums['fp']}</div><div class="l">false positives on {nums['benign']} normal CRM tasks</div></div>
          <div class="row"><div class="n">{nums['ws_none']} &rarr; {nums['ws_leash']}</div><div class="l">AgentDojo workspace attack success,<br>no defense vs Leash (hijacked replay)</div></div>
          <div class="c">Replays of the exact tool calls a fully hijacked agent makes; they measure the policy, not a model.<br>
          Related work: Google DeepMind CaMeL, Microsoft FIDES, Invariant Gateway (Snyk).</div>"""
        await dash.evaluate("([h,b]) => window.__lv.results(h,b)",
                            [res_html, {"left": "1222px", "top": "200px", "width": "668px"}])
        await R.hold("beat6", t0)
        R.seg("beat6", t0, [{"page": "dash", "from": t0, "to": time.time()}])

        await asyncio.sleep(0.5)
        await cd.stop()
        await ca.stop()
        await asyncio.sleep(0.5)
        await browser.close()

    (WORK / "timeline.json").write_text(json.dumps(
        {"segments": R.segments, "frames": {"dash": cd.frames, "att": ca.frames}, "notes": R.notes,
         "numbers": nums}, indent=1))
    print("notes:", json.dumps(R.notes, indent=1))
    print(f"frames: dash={len(cd.frames)} att={len(ca.frames)}")

    print("leaving the stack clean (demo.py beat 0, Leash ON)", flush=True)
    reset_stack()


if __name__ == "__main__":
    asyncio.run(main())
