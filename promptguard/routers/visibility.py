"""Per-field visibility for end users (RU-F07) and service configuration."""

from __future__ import annotations

import os

from fastapi import APIRouter

from .. import config, store
from ..schemas import VisibilitySettings
from ..security import Admin

router = APIRouter(tags=["administration"])


@router.get("/visibility", response_model=VisibilitySettings, tags=["analysis"])
def get_visibility() -> VisibilitySettings:
    """Readable by anyone: the UI needs it to know which fields to render."""
    with store.lock:
        return store.visibility


@router.put("/visibility", response_model=VisibilitySettings)
def update_visibility(settings: VisibilitySettings, _: Admin) -> VisibilitySettings:
    return store.set_visibility(settings)


@router.get("/config")
def get_configuration(_: Admin) -> dict[str, object]:
    with store.lock:
        accounts = [
            {"username": name, "role": entry["role"]} for name, entry in store.users.items()
        ]
    return {
        "default_policy_id": "moderate",
        "screening_modes": ["lax", "moderate", "strict"],
        "api_key_configured": bool(os.getenv("PROMPT_GUARD_API_KEY")),
        "classifier_url": config.CLASSIFIER_URL,
        "session_ttl_seconds": config.SESSION_TTL_SECONDS,
        "max_result_history": config.MAX_RESULT_HISTORY,
        "accounts": accounts,
    }
