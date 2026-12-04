#!/usr/bin/env python3
"""Assemble Leash demo v2 from $WORK/timeline.json (screencast frames) + $WORK/audio (tts_v2.py).

    python video/v2/assemble_v2.py --out /tmp/lv2/out.mp4
"""
import argparse, json, os, subprocess
from pathlib import Path

WORK = Path(os.environ.get("LEASH_VIDEO_WORK", "/tmp/lv2"))
LEAD = 0.3
FPS = 30
ORDER = ["hook", "leak", "how", "reason", "consent", "proof", "enterprise", "close"]


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--out", required=True); a = ap.parse_args()
    tl = json.loads((WORK / "timeline.json").read_text())
    man = json.loads((WORK / "audio" / "manifest.json").read_text())["segments"]
    frames = tl["frames"]
    segs = {s["name"]: s for s in tl["segments"]}
    parts = []
    sd = WORK / "seg"; sd.mkdir(exist_ok=True)
    for name in ORDER:
        s = segs[name]
        lines, total = [], 0.0
        for page, t_a, t_b in s["views"]:
            fr = frames[page]
            before = [f for f in fr if f["ts"] <= t_a]
            seq = ([before[-1]] if before else fr[:1]) + [f for f in fr if t_a < f["ts"] < t_b]
            for i, f in enumerate(seq):
                start = t_a if i == 0 else f["ts"]
                end = seq[i + 1]["ts"] if i + 1 < len(seq) else t_b
                d = max(0.001, end - start)
                lines += [f"file '{f['file']}'", f"duration {d:.4f}"]
                total += d
        lines.append(lines[-2])  # concat demuxer: repeat last file
        lst = sd / f"{name}.txt"; lst.write_text("\n".join(lines) + "\n")
        aud = man[name]["file"]
        vdur = max(total, man[name]["dur"] + LEAD + 0.4)
        out = sd / f"{name}.mp4"
        subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "concat", "-safe", "0", "-i", str(lst), "-i", aud,
                        "-filter_complex",
                        f"[0:v]fps={FPS},scale=1920:1080:flags=lanczos,format=yuv420p,tpad=stop_mode=clone:stop_duration=5,trim=duration={vdur:.3f}[v];"
                        f"[1:a]adelay={int(LEAD*1000)}|{int(LEAD*1000)},apad,atrim=duration={vdur:.3f},aresample=48000[aa]",
                        "-map", "[v]", "-map", "[aa]", "-c:v", "libx264", "-preset", "medium", "-crf", "18",
                        "-c:a", "aac", "-b:a", "192k", "-ac", "2", "-r", str(FPS), str(out)], check=True)
        print(f"{name:<11} video {vdur:5.1f}s voice {man[name]['dur']:5.1f}s", flush=True)
        parts.append(out)
    lst = sd / "all.txt"; lst.write_text("".join(f"file '{p}'\n" for p in parts))
    subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "concat", "-safe", "0", "-i", str(lst), "-c", "copy",
                    "-movflags", "+faststart", a.out], check=True)
    print("wrote", a.out)


main()
