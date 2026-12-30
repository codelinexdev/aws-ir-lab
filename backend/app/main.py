"""AWS Security Incident Response Lab - backend API."""

from __future__ import annotations

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from .aws_guard import describe_target
from .lab_state import read_state
from .missions import MISSIONS

app = FastAPI(
    title="AWS IR Lab API",
    description=(
        "Local-only training lab. Every AWS call is pinned to the local emulator "
        "by app.aws_guard."
    ),
    version="0.2.0",
)

# The dashboard is served from the same host but a different port in dev.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:5173", "http://localhost:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# MISSIONS comes from .missions (single registry, shared with lab_state).


@app.get("/health")
def health() -> dict:
    """Liveness plus the guard's view of where AWS calls would go."""
    return {"status": "ok", "target": describe_target()}


@app.get("/api/state")
def state() -> dict:
    """Real, measured lab state. This is what the dashboard renders."""
    return read_state()


@app.get("/api/missions")
def list_missions() -> dict:
    """Mission catalogue with seeded/completed flags taken from the store."""
    items = []
    for mission_id, module in MISSIONS.items():
        detail = module.get_detail()
        items.append(
            {
                "id": mission_id,
                "title": detail.get("title"),
                "seeded": detail.get("seeded", False),
                "completed": detail.get("completed", False),
            }
        )
    return {"missions": items}


@app.get("/api/missions/{mission_id}")
def mission_detail(mission_id: str) -> dict:
    module = MISSIONS.get(mission_id)
    if module is None:
        raise HTTPException(status_code=404, detail=f"unknown mission: {mission_id}")
    return module.get_detail()


@app.post("/api/missions/{mission_id}/seed")
def mission_seed(mission_id: str, force: bool = False) -> dict:
    module = MISSIONS.get(mission_id)
    if module is None:
        raise HTTPException(status_code=404, detail=f"unknown mission: {mission_id}")
    return module.seed(force=force)


@app.post("/api/missions/{mission_id}/reset")
def mission_reset(mission_id: str) -> dict:
    """Return the mission to its starting state."""
    module = MISSIONS.get(mission_id)
    if module is None:
        raise HTTPException(status_code=404, detail=f"unknown mission: {mission_id}")
    module.teardown()
    return module.seed(force=False)


@app.post("/api/missions/{mission_id}/validate")
def mission_validate(mission_id: str) -> dict:
    module = MISSIONS.get(mission_id)
    if module is None:
        raise HTTPException(status_code=404, detail=f"unknown mission: {mission_id}")
    return module.validate()
