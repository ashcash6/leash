# Leash demo video v2

Output: /mnt/project-files/leash/video/leash-demo-v2.mp4 (about 2 minutes, 1920x1080, 30 fps).

## Voice (ElevenLabs)
- Voice: "Chris", voice_id `iP95p4xoKVk53GoZ742B` (premade; labels: casual, conversational, American, middle-aged male).
  Chosen over Eric (`cjVigY5qzO86Huf0OWal`), Roger (`CwhRBWXzGAHq8TQ4Fs17`) and Will (`bIHbv24MWmeRgasZH58o`),
  which were all sampled with the same two sentences. v1 used Brian (`nPczCjzI2devNBz1zQrb`, deep narrator), which read as robotic.
  The API key lacks `voices_read`, so the pick is by ElevenLabs' published premade labels, not by listening.
- Model: `eleven_multilingual_v2`
- Settings: stability 0.40, similarity_boost 0.75, style 0.25, use_speaker_boost true, speed 1.03
- One request per segment (with previous_text/next_text) via `/with-timestamps`, so on-screen steps follow the voice.
- Note: the account ran out of ElevenLabs credits after this render (quota 10000), so new lines need a top-up.

## Pipeline (video/v2/)
1. `python3 video/v2/tts_v2.py [segment ...]` -> /tmp/lv2/audio/{segment}.mp3 + manifest.json (text in narration_v2.json)
2. `/tmp/pwvenv/bin/python video/v2/record_v2.py` -> records cards.html scenes and the live dashboard/attacker
   panel (zoom.js scales the page onto one element at a time), drives demo.py beats 1-4, leaves the stack at beat 0 (Leash ON)
3. `/tmp/pwvenv/bin/python video/v2/assemble_v2.py --out OUT.mp4`

## Story (about 2 minutes)
hook (ForcedLeak) -> Leash off, the leak (scripted compromised agent) -> Label / Check / Act graphic ->
the real block reason -> consent from Ketch, Approve 11, live revoke denied -> proof numbers (36 -> 0;
103 -> 4 of 105, 0 executed; design reviewed by Yuhao Wu) -> enterprise (wrap, signed audit log, shadow mode) -> close.
