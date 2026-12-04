#!/usr/bin/env python3
"""Shorten long internal pauses in the v4 TTS (any silence > MAXP becomes MAXP); remaps line offsets/marks."""
import json, re, subprocess, os
from pathlib import Path
WORK = Path(os.environ.get("LEASH_VIDEO_WORK", "/tmp/lv4"))
RAW, AUD = WORK / "audio_raw", WORK / "audio"
MAXP = 0.38
man = json.loads((RAW / "manifest.json").read_text())
for name, s in man["segments"].items():
    src = RAW / f"{name}.mp3"
    err = subprocess.run(["ffmpeg", "-i", str(src), "-af", "silencedetect=n=-40dB:d=0.3", "-f", "null", "-"], capture_output=True, text=True).stderr
    st = [float(x) for x in re.findall(r"silence_start: ([\d.]+)", err)]
    en = [float(x) for x in re.findall(r"silence_end: ([\d.]+)", err)]
    cuts = []  # (a, b) removed
    for a, b in zip(st, en):
        if b - a > MAXP and a > 0.05 and b < s["dur"] - 0.05:
            m = (a + b) / 2; h = (b - a - MAXP) / 2
            cuts.append((m - h, m + h))
    keep, t = [], 0.0
    for a, b in cuts:
        keep.append((t, a)); t = b
    keep.append((t, None))
    f = "".join(f"[0:a]atrim=start={a:.3f}" + (f":end={b:.3f}" if b else "") + f",asetpts=PTS-STARTPTS[k{i}];" for i, (a, b) in enumerate(keep))
    f += "".join(f"[k{i}]" for i in range(len(keep))) + f"concat=n={len(keep)}:v=0:a=1[o]"
    out = AUD / f"{name}.wav"
    subprocess.run(["ffmpeg", "-y", "-v", "error", "-i", str(src), "-filter_complex", f, "-map", "[o]", "-ar", "44100", str(out)], check=True)
    rm = lambda x: round(x - sum(min(b, x) - a for a, b in cuts if a < x), 3)
    s["offsets"] = [rm(o) for o in s["offsets"]]
    s["marks"] = {k: rm(v) for k, v in s.get("marks", {}).items()}
    s["speech_end"] = rm(s["speech_end"])
    s["dur"] = round(float(subprocess.check_output(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(out)])), 3)
    s["file"] = str(out)
    print(f"{name:<10} {s['dur']:5.1f}s cut {sum(b-a for a,b in cuts):.2f}s offsets={s['offsets']} marks={s['marks']}")
man["total"] = round(sum(s["dur"] for s in man["segments"].values()), 1)
(AUD / "manifest.json").write_text(json.dumps(man, indent=1))
print("total", man["total"])
