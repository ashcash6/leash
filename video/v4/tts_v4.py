#!/usr/bin/env python3
"""v2 voiceover: one ElevenLabs request per segment with character timestamps -> per-line offsets."""
import base64, json, os, re, subprocess, sys, time, urllib.request
from pathlib import Path
HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
WORK = Path(os.environ.get("LEASH_VIDEO_WORK", "/tmp/lv4"))
AUD = WORK / "audio"; AUD.mkdir(parents=True, exist_ok=True)
VOICE = os.environ.get("ELEVENLABS_VOICE_ID", "iP95p4xoKVk53GoZ742B")  # "Chris": premade, casual, conversational, american, middle-aged male
MODEL = "eleven_multilingual_v2"
SETTINGS = {"stability": 0.4, "similarity_boost": 0.75, "style": 0.25, "use_speaker_boost": True, "speed": 1.10}
for line in (REPO / ".env").read_text().splitlines():
    m = re.match(r"\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$", line)
    if m and m.group(1) not in os.environ:
        os.environ[m.group(1)] = m.group(2).strip().strip('"').strip("'")
KEY = os.environ["ELEVENLABS_API_KEY"]
segs = json.loads((HERE / "narration_v4.json").read_text())
only = set(sys.argv[1:])
man_path = AUD / "manifest.json"
man = json.loads(man_path.read_text()) if man_path.exists() else {"voice": VOICE, "model": MODEL, "settings": SETTINGS, "segments": {}}
names = list(segs)
for i, (seg, lines) in enumerate(segs.items()):
    if only and seg not in only:
        continue
    text = " ".join(lines)
    body = {"text": text, "model_id": MODEL, "voice_settings": SETTINGS}
    if i > 0: body["previous_text"] = " ".join(segs[names[i - 1]])
    if i + 1 < len(names): body["next_text"] = " ".join(segs[names[i + 1]])
    d = None
    for attempt in range(6):
        try:
            req = urllib.request.Request(f"https://api.elevenlabs.io/v1/text-to-speech/{VOICE}/with-timestamps?output_format=mp3_44100_128",
                data=json.dumps(body).encode(), method="POST", headers={"xi-api-key": KEY, "Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=120) as r:
                d = json.loads(r.read()); break
        except Exception as e:
            print("retry", seg, e, getattr(e, "read", lambda: b"")()[:200], file=sys.stderr); time.sleep(4)
    mp3 = AUD / f"{seg}.mp3"; mp3.write_bytes(base64.b64decode(d["audio_base64"]))
    al = d.get("alignment") or d.get("normalized_alignment")
    starts = al["character_start_times_seconds"]; ends = al["character_end_times_seconds"]
    offs, pos = [], 0
    for ln in lines:
        offs.append(round(starts[min(pos, len(starts) - 1)], 3)); pos += len(ln) + 1
    dur = float(subprocess.check_output(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(mp3)]))
    marks = {}
    if "approve the other" in text:
        marks["approve"] = round(starts[text.index("approve the other")], 3)
    man["segments"][seg] = {"marks": marks, "lines": lines, "offsets": offs, "dur": round(dur, 3), "speech_end": round(ends[-1], 3), "file": str(mp3)}
    print(f"{seg:<10} {dur:5.1f}s offsets={offs}", flush=True)
man["total"] = round(sum(s["dur"] for s in man["segments"].values()), 1)
man_path.write_text(json.dumps(man, indent=1))
print("total speech", man["total"], "words", sum(len(" ".join(l).split()) for l in segs.values()))
