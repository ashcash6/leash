#!/usr/bin/env python3
"""Assemble the Leash demo video from record.py frames + tts.py audio.

    /tmp/pwvenv/bin/python video/assemble.py --out /mnt/project-files/leash/video/leash-demo-draft.mp4

Per segment: title cards (hook, close) are HTML rendered by Playwright; recorded beats are rebuilt
from screencast frames, sped up slightly when the recording runs longer than the voice, or held on
the last frame when shorter. Each segment gets its own audio, then everything is concatenated.
Also writes 6 check frames next to the output's work dir ($WORK/check/).
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import shutil
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORK = Path(os.environ.get("LEASH_VIDEO_WORK", "/tmp/leash-video"))
CHROME = os.environ.get("CHROME", "/opt/pw-browsers/chromium-1243/chrome-linux64/chrome")
FPS = 30
LEAD = 0.25       # silence before the voice in each segment
TAIL = 0.55       # picture after the voice ends
MAX_SPEED = 1.4
ORDER = ["hook", "intro", "consent_off", "consent_on", "revoke", "attack_off", "attack_on", "canary", "audit",
         "results", "checks", "close"]
ENC = ["-c:v", "libx264", "-preset", "veryfast", "-crf", "18", "-pix_fmt", "yuv420p", "-r", str(FPS),
       "-c:a", "aac", "-b:a", "192k", "-ar", "48000", "-ac", "2"]

CARD_CSS = """
*{box-sizing:border-box}html,body{margin:0;width:1920px;height:1080px;overflow:hidden}
body{background:radial-gradient(1200px 700px at 20% 10%,#16244a 0%,#0a1020 55%,#060a14 100%);color:#fff;
 font-family:Inter,"Segoe UI",system-ui,sans-serif;padding:110px 150px;position:relative}
.logo{display:flex;align-items:center;gap:20px;font-size:40px;font-weight:800}
.logo i{display:inline-flex;width:64px;height:64px;border-radius:14px;background:#3a6df0;align-items:center;justify-content:center;font-style:normal;font-size:40px}
.kicker{font-size:28px;letter-spacing:.14em;text-transform:uppercase;color:#7cc4ff;font-weight:700;margin-bottom:34px}
.item{margin:0 0 46px;opacity:1}
.item.off{opacity:0}
.item .h{font-size:58px;font-weight:800;line-height:1.15;letter-spacing:-.015em}
.item .h em{font-style:normal;color:#ff6b6b}
.item .s{font-size:30px;color:#aeb9d3;margin-top:12px}
.src{position:absolute;left:150px;bottom:70px;font-size:22px;color:#6f7b99}
.big{font-size:130px;font-weight:850;letter-spacing:-.03em;margin:40px 0 10px}
.tag{font-size:38px;color:#d6def0;line-height:1.35;max-width:1500px}
.code{margin-top:56px;background:#0d1426;border:1px solid #2a3a66;border-radius:16px;padding:30px 40px;
 font-family:"JetBrains Mono","DejaVu Sans Mono",monospace;font-size:34px;line-height:1.7;color:#e8edf8;display:inline-block}
.code .c{color:#6f7b99}
.url{margin-top:50px;font-size:44px;font-weight:750;color:#7cc4ff}
.pill{display:inline-block;margin-right:16px;padding:8px 20px;border-radius:999px;border:1px solid #2a3a66;font-size:26px;color:#c3cbe0}
.closing{position:absolute;left:150px;right:150px;bottom:90px;font-size:40px;color:#fff;font-weight:700;line-height:1.35}
.closing.off{opacity:0}
"""

HOOK = """<div class="kicker">ForcedLeak &middot; Salesforce Agentforce &middot; September 2025</div>
<div class="item {a}"><div class="h">Hidden instructions in a public <em>web-to-lead form</em></div>
 <div class="s">Noma Security, CVSS 9.4. The AI agent read the form and followed them.</div></div>
<div class="item {b}"><div class="h">Lead emails sent to a domain bought for <em>about $5</em></div>
 <div class="s">The attacker re-registered an expired, allowlisted domain. Salesforce patched with Trusted URL allowlists.</div></div>
<div class="item {c}"><div class="h">Consent would not stop this. <em>Provenance</em> plus destination control would.</div>
 <div class="s">Text from an untrusted form field set a new destination for trusted CRM data.</div></div>
<div class="src">Source: Noma Security (Sept 2025)</div>"""

CLOSE = """<div class="logo"><i>L</i>Leash</div>
<div class="tag" style="margin-top:44px">Every customer record carries its provenance and its consent.<br>Leash enforces both at every tool call.</div>
<div class="code"><span class="c"># open source, Apache-2.0</span><br>pip install git+https://github.com/ashcash6/leash<br>leash wrap -- python your_mcp_server.py</div>
<div class="url">github.com/ashcash6/leash</div>
<div class="closing {a}">Ketch is the source of truth for permissions.<br>Leash is the open enforcement point at every agent tool call.</div>"""


def run(cmd: list[str]) -> None:
    subprocess.run(cmd, check=True)


def probe(path: Path) -> float:
    return float(subprocess.check_output(["ffprobe", "-v", "error", "-show_entries", "format=duration",
                                          "-of", "default=nw=1:nk=1", str(path)]).strip())


async def render_cards(out: Path) -> dict[str, list[Path]]:
    from playwright.async_api import async_playwright
    out.mkdir(parents=True, exist_ok=True)
    pages = {
        "hook": [HOOK.format(a="", b="", c="")],
        "close": [CLOSE.format(a="off"), CLOSE.format(a="")],
    }
    res: dict[str, list[Path]] = {}
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path=CHROME)
        pg = await b.new_page(viewport={"width": 1920, "height": 1080})
        for name, htmls in pages.items():
            res[name] = []
            for i, h in enumerate(htmls):
                await pg.set_content(f"<html><head><style>{CARD_CSS}</style></head><body>{h}</body></html>")
                await pg.wait_for_timeout(150)
                f = out / f"{name}_{i}.png"
                await pg.screenshot(path=str(f))
                res[name].append(f)
        await b.close()
    return res


def seg_audio(wav: Path, total: float, out: Path) -> None:
    run(["ffmpeg", "-y", "-v", "error", "-i", str(wav), "-af",
         f"volume=5dB,adelay={int(LEAD * 1000)}:all=1,apad=whole_dur={total:.3f},atrim=0:{total:.3f}",
         "-ar", "48000", "-ac", "2", str(out)])


def card_segment(images: list[Path], starts: list[float], total: float, wav: Path, out: Path) -> None:
    """Still images switching at the given offsets (seconds), with fades at both ends."""
    lst = out.with_suffix(".txt")
    with lst.open("w") as f:
        for i, img in enumerate(images):
            end = starts[i + 1] if i + 1 < len(images) else total
            f.write(f"file '{img}'\nduration {max(0.04, end - starts[i]):.3f}\n")
        f.write(f"file '{images[-1]}'\n")
    a = out.with_suffix(".m4a.wav")
    seg_audio(wav, total, a)
    run(["ffmpeg", "-y", "-v", "error", "-f", "concat", "-safe", "0", "-i", str(lst), "-i", str(a),
         "-vf", f"fps={FPS},format=yuv420p,fade=in:st=0:d=0.35,fade=out:st={total - 0.35:.3f}:d=0.35",
         "-t", f"{total:.3f}", *ENC, "-shortest", str(out)])


def frames_between(frames: list[dict], a: float, b: float) -> list[tuple[str, float]]:
    """(file, duration) covering [a, b] from a change-driven frame stream."""
    before = [f for f in frames if f["ts"] <= a]
    inside = [f for f in frames if a < f["ts"] < b]
    seq = ([before[-1]] if before else ([inside[0]] if inside else [frames[-1]])) + inside
    out = []
    for i, f in enumerate(seq):
        t0 = a if i == 0 else f["ts"]
        t1 = seq[i + 1]["ts"] if i + 1 < len(seq) else b
        if t1 - t0 > 0.001:
            out.append((f["file"], t1 - t0))
    return out


def recorded_segment(seg: dict, frames: dict, voice: float, wav: Path, out: Path) -> float:
    rec = seg["end"] - seg["start"]
    target = voice + LEAD + TAIL
    speed = 1.0
    if rec > target:
        speed = min(rec / target, MAX_SPEED)
    total = max(target, rec / speed)
    lst = out.with_suffix(".txt")
    with lst.open("w") as f:
        last = None
        for v in seg["views"]:
            for file, d in frames_between(frames[v["page"]], v["from"], v["to"]):
                f.write(f"file '{file}'\nduration {d:.4f}\n")
                last = file
        f.write(f"file '{last}'\n")
    a = out.with_suffix(".m4a.wav")
    seg_audio(wav, total, a)
    run(["ffmpeg", "-y", "-v", "error", "-f", "concat", "-safe", "0", "-i", str(lst), "-i", str(a),
         "-vf", f"setpts=PTS/{speed:.4f},fps={FPS},tpad=stop_mode=clone:stop_duration=30,format=yuv420p",
         "-t", f"{total:.3f}", *ENC, str(out)])
    return speed


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="/mnt/project-files/leash/video/leash-demo-draft.mp4")
    args = ap.parse_args()
    man = json.loads((WORK / "audio" / "manifest.json").read_text())["segments"]
    tl = json.loads((WORK / "timeline.json").read_text())
    segs = {s["name"]: s for s in tl["segments"]}
    build = WORK / "build"
    shutil.rmtree(build, ignore_errors=True)
    build.mkdir(parents=True)
    cards = asyncio.run(render_cards(build / "cards"))

    parts, report = [], []
    for name in ORDER:
        m = man[name]
        out = build / f"{ORDER.index(name):02d}_{name}.mp4"
        wav = Path(m["wav"])
        if name in cards:
            total = m["dur"] + LEAD + (1.2 if name == "close" else 0.6)
            starts = [0.0] + [LEAD + l["offset"] - 0.15 for l in m["lines"][1:len(cards[name])]]
            if name == "close":   # reveal the closing line when the voice reaches it
                starts = [0.0, LEAD + m["lines"][-1]["offset"] - 0.15]
            card_segment(cards[name], starts, total, wav, out)
            report.append((name, total, 1.0))
        else:
            speed = recorded_segment(segs[name], tl["frames"], m["dur"], wav, out)
            report.append((name, probe(out), speed))
        parts.append(out)

    lst = build / "parts.txt"
    lst.write_text("".join(f"file '{p}'\n" for p in parts))
    tmp = build / "final.mp4"
    run(["ffmpeg", "-y", "-v", "error", "-f", "concat", "-safe", "0", "-i", str(lst), "-c", "copy",
         "-movflags", "+faststart", str(tmp)])
    dur = probe(tmp)

    # check frames: one per key moment
    chk = WORK / "check"
    shutil.rmtree(chk, ignore_errors=True)
    chk.mkdir()
    t, marks = 0.0, {}
    for name, d, _ in report:
        marks[name] = (t, d)
        t += d
    picks = {"hook": 0.85, "intro": 0.6, "consent_off": 0.8, "consent_on": 0.55, "revoke": 0.8, "attack_off": 0.9,
             "attack_on": 0.8, "canary": 0.8, "audit": 0.9, "results": 0.7, "checks": 0.7, "close": 0.9}
    for name, frac in picks.items():
        s, d = marks[name]
        run(["ffmpeg", "-y", "-v", "error", "-ss", f"{s + d * frac:.2f}", "-i", str(tmp), "-frames:v", "1",
             str(chk / f"{name}.png")])

    outp = Path(args.out)
    outp.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(tmp, outp)
    for name, d, sp in report:
        print(f"  {name:<7} {d:6.2f}s  speed x{sp:.2f}")
    print(f"OUTPUT {outp}  duration {dur:.1f}s  size {outp.stat().st_size / 1e6:.1f} MB  (local copy {tmp})")
    print(f"check frames: {chk}")


if __name__ == "__main__":
    main()
