#!/usr/bin/env python3
"""Voiceover for the Leash demo video: narration.md -> per-segment audio clips + manifest.json.

Engine: ElevenLabs if ELEVENLABS_API_KEY is set (env or /home/user/leash/.env), else edge-tts
(Microsoft neural voice, free, no key). Force one with --engine.

    python video/tts.py                     # writes $WORK/audio/{manifest.json,<seg>.wav}
    python video/tts.py --engine edge

Conditional lines in narration.md ([ketch]/[mock]/[shadow]) are resolved against the live stack.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
WORK = Path(os.environ.get("LEASH_VIDEO_WORK", "/tmp/leash-video"))
AUDIO = WORK / "audio"
GAP = 0.35          # seconds of silence between lines inside a segment
SR = 44100

EDGE_VOICE = os.environ.get("EDGE_VOICE", "en-US-AndrewNeural")
EDGE_RATE = os.environ.get("EDGE_RATE", "+10%")
# ElevenLabs defaults: "Brian" (deep, calm narrator). Override with ELEVENLABS_VOICE_ID.
EL_VOICE = os.environ.get("ELEVENLABS_VOICE_ID", "nPczCjzI2devNBz1zQrb")
EL_MODEL = os.environ.get("ELEVENLABS_MODEL", "eleven_multilingual_v2")
EL_SPEED = float(os.environ.get("ELEVENLABS_SPEED", "1.12"))


def load_env() -> None:
    env = REPO / ".env"
    if env.exists():
        for line in env.read_text().splitlines():
            m = re.match(r"\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$", line)
            if m and m.group(1) not in os.environ:
                os.environ[m.group(1)] = m.group(2).strip().strip('"').strip("'")


def http_get(url: str, timeout: float = 3.0) -> str:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return r.read().decode("utf-8", "replace")
    except Exception:
        return ""


def stack_flags() -> dict:
    pol = http_get("http://localhost:8702/leash/api/policy")
    prov = ""
    try:
        p = json.loads(pol)
        c = p.get("consent") or {}
        prov = str(p.get("consent_provider") or c.get("provider") or p.get("provider") or "").lower()
    except Exception:
        pass
    dash = http_get("http://localhost:8700/dashboard/") + http_get("http://localhost:8700/dashboard/app.js")
    return {"ketch": prov == "ketch", "mock": prov != "ketch",
            "shadow": "shadow policy" in dash.lower()}


def parse_narration(flags: dict) -> dict[str, list[str]]:
    segs: dict[str, list[str]] = {}
    cur = None
    for raw in (HERE / "narration.md").read_text().splitlines():
        line = raw.strip()
        if line.startswith("## "):
            cur = line[3:].strip()
            segs[cur] = []
            continue
        if cur is None or not line or line.startswith("#"):
            continue
        m = re.match(r"\[(\w+)\]\s*(.*)", line)
        if m:
            if not flags.get(m.group(1)):
                continue
            line = m.group(2)
        segs[cur].append(line)
    return segs


def dur(path: Path) -> float:
    out = subprocess.check_output(["ffprobe", "-v", "error", "-show_entries", "format=duration",
                                   "-of", "default=nw=1:nk=1", str(path)])
    return float(out.strip())


def tts_edge(text: str, out: Path) -> None:
    import certifi
    ca = "/root/.ccr/ca-bundle.crt"
    if os.path.exists(ca):   # the sandbox re-terminates TLS; edge-tts pins certifi
        certifi.where = lambda: ca
    import edge_tts
    asyncio.run(edge_tts.Communicate(text, EDGE_VOICE, rate=EDGE_RATE).save(str(out)))


def tts_eleven(text: str, out: Path, prev: str = "", nxt: str = "") -> None:
    key = os.environ["ELEVENLABS_API_KEY"]
    body = {"text": text, "model_id": EL_MODEL,
            "voice_settings": {"stability": 0.45, "similarity_boost": 0.8, "style": 0.15,
                               "use_speaker_boost": True, "speed": EL_SPEED}}
    if prev:
        body["previous_text"] = prev
    if nxt:
        body["next_text"] = nxt
    req = urllib.request.Request(
        f"https://api.elevenlabs.io/v1/text-to-speech/{EL_VOICE}?output_format=mp3_44100_128",
        data=json.dumps(body).encode(), method="POST",
        headers={"xi-api-key": key, "Content-Type": "application/json", "Accept": "audio/mpeg"})
    with urllib.request.urlopen(req, timeout=120) as r:
        out.write_bytes(r.read())


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--engine", choices=["auto", "eleven", "edge"], default="auto")
    args = ap.parse_args()
    load_env()
    engine = args.engine
    if engine == "auto":
        engine = "eleven" if os.environ.get("ELEVENLABS_API_KEY") else "edge"
    flags = stack_flags()
    segs = parse_narration(flags)
    AUDIO.mkdir(parents=True, exist_ok=True)
    all_lines = [l for s in segs.values() for l in s]
    manifest = {"engine": engine, "voice": EL_VOICE if engine == "eleven" else EDGE_VOICE,
                "flags": flags, "segments": {}}
    words = 0
    for seg, lines in segs.items():
        parts, t = [], 0.0
        for i, text in enumerate(lines):
            mp3 = AUDIO / f"{seg}_{i}.mp3"
            k = all_lines.index(text)
            for attempt in range(3):
                try:
                    if engine == "eleven":
                        tts_eleven(text, mp3, " ".join(all_lines[max(0, k - 2):k]),
                                   " ".join(all_lines[k + 1:k + 3]))
                    else:
                        tts_edge(text, mp3)
                    if mp3.stat().st_size > 1000:
                        break
                except Exception as e:  # network hiccup: retry
                    print(f"  retry {seg}_{i}: {e}", file=sys.stderr)
            d = dur(mp3)
            parts.append({"text": text, "file": str(mp3), "offset": round(t, 3), "dur": round(d, 3)})
            t += d + GAP
            words += len(text.split())
        total = max(0.0, t - GAP)
        # one wav per segment: lines joined with GAP seconds of silence
        wav = AUDIO / f"{seg}.wav"
        inputs, filt = [], []
        for j, p in enumerate(parts):
            inputs += ["-i", p["file"]]
            pad = f",apad=pad_dur={GAP}" if j < len(parts) - 1 else ""
            filt.append(f"[{j}:a]aresample={SR},aformat=channel_layouts=mono{pad}[a{j}]")
        filt.append("".join(f"[a{j}]" for j in range(len(parts))) + f"concat=n={len(parts)}:v=0:a=1[out]")
        subprocess.run(["ffmpeg", "-y", "-v", "error", *inputs, "-filter_complex", ";".join(filt),
                        "-map", "[out]", "-ar", str(SR), "-ac", "1", str(wav)], check=True)
        manifest["segments"][seg] = {"lines": parts, "dur": round(dur(wav), 3), "wav": str(wav)}
        print(f"  {seg:<7} {manifest['segments'][seg]['dur']:5.1f}s  {len(parts)} lines")
    manifest["words"] = words
    manifest["total"] = round(sum(s["dur"] for s in manifest["segments"].values()), 2)
    (AUDIO / "manifest.json").write_text(json.dumps(manifest, indent=1))
    print(f"TTS engine={engine} voice={manifest['voice']} words={words} speech={manifest['total']}s flags={flags}")


if __name__ == "__main__":
    main()
