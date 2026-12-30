"""Small JSON-file store for mission progress.

Deliberately simple: a single file, atomic writes, a process lock. The lab has
one user and no concurrency to speak of, so a database would be overkill and
would hide what is happening.

State lives in a Docker volume so progress survives a container restart, but a
`docker compose down -v` wipes it, which is the behaviour a learner expects.
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Any

DATA_DIR = Path(os.environ.get("LAB_DATA_DIR", "/var/lib/ir-lab"))
STATE_FILE = DATA_DIR / "mission-state.json"
EVIDENCE_DIR = Path(os.environ.get("LAB_EVIDENCE_DIR", "/var/lib/ir-lab/evidence"))

_lock = threading.Lock()


def _ensure_dirs() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)


def load() -> dict[str, Any]:
    """Read the whole state file. A missing or corrupt file is an empty state."""
    with _lock:
        if not STATE_FILE.exists():
            return {}
        try:
            return json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            # A corrupt file must not brick the lab; start clean instead.
            return {}


def save(state: dict[str, Any]) -> None:
    """Write atomically so a crash cannot leave a half-written file."""
    with _lock:
        _ensure_dirs()
        fd, tmp = tempfile.mkstemp(dir=str(DATA_DIR), suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(state, handle, indent=2, ensure_ascii=False)
            os.replace(tmp, STATE_FILE)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)


def get_mission(mission_id: str) -> dict[str, Any]:
    return load().get(mission_id, {})


def set_mission(mission_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    state = load()
    state[mission_id] = payload
    save(state)
    return payload


def patch_mission(mission_id: str, **fields: Any) -> dict[str, Any]:
    state = load()
    entry = state.get(mission_id, {})
    entry.update(fields)
    state[mission_id] = entry
    save(state)
    return entry


def clear_mission(mission_id: str) -> None:
    state = load()
    state.pop(mission_id, None)
    save(state)
