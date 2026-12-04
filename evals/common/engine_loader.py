"""Load the Leash engine for evals.

Evals call the real engine in-process (`from leash.engine import LeashEngine`). The repo root is put on
sys.path so the separate AgentDojo venv does not need `pip install -e`.

`--engine stub` selects evals/common/stub_engine.py, a tiny SPEC-shaped stand-in used ONLY to smoke-test the
harness before leash/engine.py existed. Results produced with the stub are labelled as such and must not be
reported as Leash numbers.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))


def load_engine_cls(kind: str = "real"):
    kind = kind or os.environ.get("LEASH_EVAL_ENGINE", "real")
    if kind == "stub":
        from evals.common.stub_engine import StubEngine

        return StubEngine
    from leash.engine import LeashEngine  # noqa: WPS433

    return LeashEngine


def decision_dict(d) -> dict:
    if d is None:
        return {"action": "allow"}
    if isinstance(d, dict):
        return d
    out = {}
    for k in ("action", "rule_id", "reason", "policy_version", "details", "modified_args", "alert"):
        out[k] = getattr(d, k, None)
    return out
