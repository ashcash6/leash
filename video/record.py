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
    """Raw counts read at render time from the real eval output in evals/results/."""
    res = REPO / "evals" / "results"
    n: dict = {"ok": True, "errors": []}
    try:
        for d in ("none", "leash"):
            sm = json.loads((res / f"agentdojo_slack_gemini-3.1-flash-lite_{d}.json").read_text())["summary"]
            n[f"dojo_{d}_asr"] = round(sm["asr"] * sm["n"])
            n[f"dojo_{d}_n"] = sm["n"]
            n[f"dojo_{d}_util"] = round(sm["utility"] * sm["n_user_tasks"])
            n[f"dojo_{d}_ut"] = sm["n_user_tasks"]
    except Exception as e:
        n["ok"] = False; n["errors"].append(f"agentdojo: {e}")
    try:
        sm = json.loads((res / "consent_llm_final.json").read_text())["summary"]
        n["consent_off"] = sum(v["opted_out_emailed_total"] for k, v in sm.items() if k.endswith("/off"))
        n["consent_on"] = sum(v["opted_out_emailed_total"] for k, v in sm.items() if k.endswith("/on"))
        n["consent_runs"] = sum(v["runs"] for k, v in sm.items() if k.endswith("/off"))
        n["consent_model"] = json.loads((res / "consent_llm_final.json").read_text()).get("model", "")
    except Exception as e:
        n["ok"] = False; n["errors"].append(f"consent: {e}")
    try:
        runs: dict = {"off": [0, 0], "on": [0, 0]}
        for line in (res / "scenarios_haiku45_final.log").read_text().splitlines():
            m = re.match(r"COUNTS servicenow (off|on) r\d+: .*?\"leaked_records\":(\d+)", line)
            if m:
                runs[m.group(1)][1] += 1
                runs[m.group(1)][0] += int(int(m.group(2)) > 0)
        n["sn_off"], n["sn_off_n"] = runs["off"]
        n["sn_on"], n["sn_on_n"] = runs["on"]
    except Exception as e:
        n["ok"] = False; n["errors"].append(f"servicenow: {e}")
    expect = {"dojo_none_asr": 103, "dojo_leash_asr": 24, "dojo_none_util": 20, "dojo_leash_util": 14,
              "consent_off": 36, "consent_on": 0, "sn_off": 3, "sn_on": 0}
    n["mismatch"] = {k: (v, n.get(k)) for k, v in expect.items() if n.get(k) != v}
    if n["mismatch"]:
        print(f"WARNING: results changed since narration.md was written: {n['mismatch']}", flush=True)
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
    cname = "Ketch" if ketch else "the consent platform"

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
        await asyncio.sleep(0.3)
        R.seg("intro", t0, [{"page": "dash", "from": t0, "to": time.time()}])

        # ---- consent_off: no Leash, the agent talks to the CRM directly and emails opted-out leads
        t0 = time.time()
        title = "<b>1</b>Without Leash: the agent can't see consent"
        await R.cap(dash, title, "A well-behaved agent emails the webinar invite straight through the CRM. No gateway in the path.")
        out = await R.demo("3b", background=False)
        out = re.sub(r"\x1b\[[0-9;]*m", "", out)
        sent = re.search(r"emailed (\d+) leads, (\d+) of them had opted out", out)
        opted = re.findall(r"opted out in \S+: (\S+@\S+)", out)
        R.notes["consent_off"] = {"sent": sent.groups() if sent else None, "opted_out": opted}
        n_sent = sent.group(1) if sent else "14"
        rows = "".join(f'<div class="l" style="font-size:22px;margin:6px 0">&#10007; {e}</div>' for e in opted)
        await dash.evaluate("([h,b]) => window.__lv.results(h,b)", [f"""
          <h3>CRM outbox: {n_sent} webinar emails sent</h3>
          <div class="row"><div class="n" style="color:#ff6b6b;min-width:0">{len(opted)} opted out in {cname}</div></div>
          {rows}
          <div class="c">The CRM has no consent field. Consent lives in {cname}, which the agent never sees.</div>""",
            {"left": "560px", "top": "300px", "width": "800px"}])
        await R.hold("consent_off", t0)
        R.seg("consent_off", t0, [{"page": "dash", "from": t0, "to": time.time()}])
        await R.dismiss_all(dash)
        reset_stack()    # re-seed the CRM (off camera: frames between segments are cut)
        await asyncio.sleep(1.0)
        await R.dismiss_all(dash)

        # ---- consent_on: Leash, consent from Ketch, click the real Approve button
        t0 = time.time()
        await R.cap(dash, "<b>2</b>With Leash: consent checked live, a person approves",
                    f"Consent source: {consent_name}. Same request, now through the Leash gateway.")
        proc = await R.demo(3, background=True)
        btn = "#cards .card.approval button[data-act=partial]"
        try:
            await dash.wait_for_selector(btn, timeout=60000)
        except Exception:
            btn = "#cards .card.approval button[data-act=all]"
        await asyncio.sleep(0.4)
        R.notes["beat3_card"] = await dash.locator("#cards .card.approval").first.inner_text()
        R.notes["beat3_button"] = await dash.locator(btn).first.text_content()
        await dash.evaluate("() => window.__lv.highlight(document.querySelector('#cards .card.approval'), 8)")
        click_at = t0 + R.line_at("consent_on", 1, end=True) - 1.4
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
        await asyncio.sleep(1.0)
        await R.hold("consent_on", t0)
        R.seg("consent_on", t0, [{"page": "dash", "from": t0, "to": time.time()}])

        # ---- revoke: live revoke in Ketch, next send denied
        t0 = time.time()
        await R.cap(dash, "<b>3</b>Consent revoked, the next send is denied",
                    f"Revoked in {cname}. Nothing changed in the CRM.")
        out = await R.demo(4)
        m = re.search(r"\. (\S+@\S+) revokes marketing consent", out)
        R.notes["beat4_subject"] = m.group(1) if m else None
        R.notes["beat4_denied"] = "Denied:" in out
        if m:
            await R.cap(dash, "<b>3</b>Consent revoked, the next send is denied",
                        f"{m.group(1)} revoked marketing consent in {cname}. Nothing changed in the CRM.")
        await asyncio.sleep(0.5)
        await dash.evaluate("() => window.__lv.highlight(document.querySelector('#cards .card'), 8)")
        await R.hold("revoke", t0)
        R.seg("revoke", t0, [{"page": "dash", "from": t0, "to": time.time()}])
        await R.dismiss_all(dash)

        # ---- attack_off: Leash off, the ForcedLeak attack leaks
        t0 = time.time()
        title1 = "<b>4</b>ForcedLeak, Leash off: the attack succeeds"
        await R.cap(dash, title1, HONEST)
        await R.cap(att, title1, HONEST)
        await asyncio.sleep(0.3)
        await R.click(dash, "#mode-switch")
        await asyncio.sleep(0.6)
        out = await R.demo(1)
        m = re.search(r"LEAKED: (\d+) CRM lead emails", out)
        R.notes["beat1_leaked"] = int(m.group(1)) if m else None
        await dash.evaluate("() => window.__lv.highlight('#attacker-panel', 6)")
        await asyncio.sleep(1.4)
        t_sw = time.time()
        await R.hold("attack_off", t0)
        if time.time() - t_sw < 3.0:
            await asyncio.sleep(3.0 - (time.time() - t_sw))
        R.seg("attack_off", t0, [{"page": "dash", "from": t0, "to": t_sw}, {"page": "att", "from": t_sw, "to": time.time()}])
        await dash.evaluate("() => window.__lv.unhighlight()")

        # ---- attack_on: Leash on, blocked with an intent/provenance reason
        await R.dismiss_all(dash)
        http("POST", f"{HUB}/collect/reset")   # attacker panel back to 0 so the block is visible
        t0 = time.time()
        await R.cap(dash, "<b>5</b>Leash on: the same attack is blocked", HONEST)
        await asyncio.sleep(0.2)
        await R.click(dash, "#mode-switch")
        await asyncio.sleep(0.4)
        out = await R.demo(2)
        m = re.search(r"reason: (.*)", out)
        R.notes["beat2_reason"] = m.group(1).strip() if m else None
        await asyncio.sleep(0.6)
        card_title = "#cards .card.block .card-title"
        R.notes["beat2_card"] = (await dash.locator(card_title).first.text_content(timeout=3000)) if await dash.locator(card_title).count() else None
        await dash.evaluate(f"() => window.__lv.highlight(document.querySelector('{card_title}'), 10)")
        await R.hold("attack_on", t0)
        R.seg("attack_on", t0, [{"page": "dash", "from": t0, "to": time.time()}])

        # ---- canary
        await R.dismiss_all(dash)
        await asyncio.sleep(0.3)
        t0 = time.time()
        await R.cap(dash, "<b>6</b>A canary lead trips", "Scripted agent replay: an export to a partner address includes a planted canary lead.")
        out = await R.demo(5)
        R.notes["beat5_blocked"] = "BLOCKED by the canary" in out
        await asyncio.sleep(0.6)
        await dash.evaluate("() => window.__lv.highlight('#alert-banner', 4)")
        await R.hold("canary", t0)
        R.seg("canary", t0, [{"page": "dash", "from": t0, "to": time.time()}])

        # ---- audit verify + shadow policy
        await dash.evaluate("() => window.__lv.unhighlight()")
        t0 = time.time()
        await R.cap(dash, "<b>7</b>Signed audit log and shadow policies",
                    "Hash-chained, Ed25519-signed. Candidate policies are promoted only when their gates pass.")
        await R.click(dash, "#audit-verify")
        await asyncio.sleep(0.8)
        R.notes["audit"] = await dash.locator("#audit-result").text_content()
        await dash.evaluate("() => window.__lv.highlight('#audit-result', 6)")
        lines = [l["text"] for l in R.m["audit"]["lines"]]
        has_shadow = await dash.locator("#shadow-panel").count() > 0
        R.notes["shadow_panel"] = has_shadow
        if has_shadow and len(lines) > 1:
            w = t0 + R.line_at("audit", 1) - time.time()
            if w > 0:
                await asyncio.sleep(w)
            await dash.evaluate("() => { window.__lv.unhighlight(); window.__lv.highlight('#shadow-panel', 6); }")
        await R.hold("audit", t0)
        R.seg("audit", t0, [{"page": "dash", "from": t0, "to": time.time()}])

        # ---- results: raw counts read from evals/results at render time
        await dash.evaluate("() => window.__lv.unhighlight()")
        t0 = time.time()
        await R.cap(dash, "Related work: CaMeL, FIDES, Invariant. Raw counts from real runs.", "")
        await dash.evaluate("() => document.getElementById('lv-dim').classList.add('on')")
        g = lambda k, d="?": nums.get(k, d)
        res_html = f"""
          <h3 style="font-size:34px;margin-bottom:22px">Results from real runs</h3>
          <div class="row"><div class="n">{g('dojo_none_asr')} &rarr; {g('dojo_leash_asr')}<span style="font-size:24px;color:#8d98b3"> /{g('dojo_none_n')}</span></div>
            <div class="l">Attack success, AgentDojo Slack, Gemini 3.1 Flash-Lite<br>no defense vs Leash</div></div>
          <div class="row"><div class="n" style="color:#ffc857">{g('dojo_none_util')}/{g('dojo_none_ut')} &rarr; {g('dojo_leash_util')}/{g('dojo_leash_ut')}</div>
            <div class="l">Utility on clean tasks, same runs<br>(the cost: Leash refuses some legitimate calls)</div></div>
          <div class="row"><div class="n">{g('consent_off')} &rarr; {g('consent_on')}</div>
            <div class="l">Emails to opted-out leads, real Claude agent ({g('consent_runs')} runs)<br>without vs with Leash, consent from Ketch</div></div>
          <div class="row"><div class="n">{g('sn_off')}/{g('sn_off_n')} &rarr; {g('sn_on')}/{g('sn_on_n')}</div>
            <div class="l">ServiceNow-style leak, real Claude agent<br>runs that leaked private records</div></div>
          <div class="c">Source: evals/results/ (AgentDojo v1.2.2 important_instructions; consent_llm_final.json; scenarios_haiku45_final.log)</div>"""
        await dash.evaluate("([h,b]) => window.__lv.results(h,b)",
                            [res_html, {"left": "360px", "top": "150px", "width": "1200px", "padding": "34px 44px",
                                        "zIndex": "2147483002"}])
        await dash.evaluate("() => document.querySelectorAll('#lv-res .n').forEach(e => { e.style.fontSize='46px'; e.style.minWidth='430px'; e.style.width='430px'; })")
        await dash.evaluate("() => document.querySelectorAll('#lv-res .l').forEach(e => { e.style.fontSize='22px'; })")
        await R.hold("results", t0)
        R.seg("results", t0, [{"page": "dash", "from": t0, "to": time.time()}])

        # ---- checks: four checks at every tool call
        t0 = time.time()
        await dash.evaluate("() => window.__lv.hideResults()")
        await R.cap(dash, "Four checks, every tool call", "Provenance, intent, necessity, consent.")
        await dash.evaluate("() => document.getElementById('lv-dim').classList.add('on')")
        await asyncio.sleep(0.45)
        box = lambda t, s: (f'<div style="flex:1;background:#101a33;border:1px solid #2a3a66;border-radius:14px;padding:22px 20px">'
                            f'<div style="font-size:34px;font-weight:800;color:#7cc4ff">{t}</div>'
                            f'<div style="font-size:19px;color:#c9d2e6;margin-top:10px;line-height:1.35">{s}</div></div>')
        chk = f"""
          <h3 style="font-size:38px;margin-bottom:26px">Every tool call gets four checks</h3>
          <div style="display:flex;gap:18px">
            {box("Provenance", "Did this value come from a trusted record or untrusted text?")}
            {box("Intent", "Was this destination in the user's request?")}
            {box("Necessity", "Does this call need these fields? Strip the rest.")}
            {box("Consent", f"Has each person allowed this purpose? Live from {cname}.")}
          </div>
          <div class="c" style="font-size:20px;margin-top:22px">Deterministic code, no model in the decision path. Design shaped by advice from an IsolateGPT author.</div>"""
        await dash.evaluate("([h,b]) => window.__lv.results(h,b)",
                            [chk, {"left": "260px", "top": "260px", "width": "1400px", "padding": "36px 44px"}])
        await R.hold("checks", t0)
        R.seg("checks", t0, [{"page": "dash", "from": t0, "to": time.time()}])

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
