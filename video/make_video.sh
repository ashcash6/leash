#!/usr/bin/env bash
# One command: voiceover -> live recording -> assembled MP4.
#
#   video/make_video.sh                                    # final: leash-demo-final.mp4
#   video/make_video.sh /mnt/project-files/leash/video/leash-demo-draft.mp4
#   ASSEMBLE_ONLY=1 video/make_video.sh                    # re-cut existing recording + audio
#
# Uses ElevenLabs when ELEVENLABS_API_KEY is in the env or /home/user/leash/.env (voice:
# ELEVENLABS_VOICE_ID), else the free edge-tts neural voice. Needs the stack up (:8700/:8701/:8702).
# Takes about 5 minutes. Leaves the stack reset with Leash ON.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="${1:-/mnt/project-files/leash/video/leash-demo-final.mp4}"
export LEASH_VIDEO_WORK="${LEASH_VIDEO_WORK:-/tmp/leash-video}"
PW=/tmp/pwvenv/bin/python
TTSPY=/tmp/ttsvenv/bin/python

if [ ! -x "$TTSPY" ] || ! "$TTSPY" -c "import edge_tts" 2>/dev/null; then
  echo "== setting up edge-tts venv (/tmp/ttsvenv)"
  uv venv -q /tmp/ttsvenv && VIRTUAL_ENV=/tmp/ttsvenv uv pip install -q edge-tts certifi
fi

if [ -z "${ASSEMBLE_ONLY:-}" ]; then
  echo "== 1/3 voiceover"
  "$TTSPY" video/tts.py
  echo "== 2/3 recording the live demo (about 2.5 minutes)"
  "$PW" video/record.py
fi
echo "== 3/3 assembling"
"$PW" video/assemble.py --out "$OUT"
ls -la "$OUT"
