"""The three screening modes and their thresholds (RU-F03).

There is no policy CRUD any more, on purpose.  ``strict``, ``moderate`` and
``lax`` are the product's vocabulary: they always exist, they cannot be
created, renamed or deleted, and the only thing an operator changes is the
pair of thresholds that decide when each layer counts as flagging.  How the
two flags are then combined is a property of the mode (``rule``) and is
reported read-only.

The whole screen is one resource, read and written atomically, so an operator
cannot leave the three modes half-saved and inconsistent with each other.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from .. import store
from ..schemas import EngineSettings, PolicyConfig, PolicyConfigUpdate, PolicySummary
from ..security import Admin

router = APIRouter(prefix="/policies", tags=["administration"])


@router.get("/available", response_model=list[PolicySummary], tags=["analysis"])
def available_policies() -> list[PolicySummary]:
    """The three modes, so any user can pick one before submitting a prompt."""
    return [
        PolicySummary(id=policy.id, name=policy.name, rule=policy.rule)
        for policy in store.ordered_policies()
    ]


@router.get("", response_model=PolicyConfig)
def get_policy_config(_: Admin) -> PolicyConfig:
    with store.lock:
        return PolicyConfig(thinking=store.engine.thinking, modes=store.ordered_policies())


@router.put("", response_model=PolicyConfig)
def update_policy_config(data: PolicyConfigUpdate, _: Admin) -> PolicyConfig:
    """Move any subset of the six thresholds, and the global reasoning switch.

    Unknown mode ids are rejected rather than silently ignored, so a typo in a
    script surfaces immediately instead of appearing to have been applied.
    """
    seen: set[str] = set()
    for mode in data.modes:
        if mode.id not in store.policies:
            raise HTTPException(status_code=404, detail=f"Unknown mode: {mode.id}")
        if mode.id in seen:
            raise HTTPException(status_code=400, detail=f"Duplicate mode: {mode.id}")
        seen.add(mode.id)

    with store.lock:
        for mode in data.modes:
            store.set_thresholds(
                mode.id, mode.lexical_threshold, mode.llm_threshold, persist=False
            )
        store.set_engine(EngineSettings(thinking=data.thinking), persist=False)
        store.save_settings()
        return PolicyConfig(thinking=store.engine.thinking, modes=store.ordered_policies())


@router.post("/reset", response_model=PolicyConfig)
def reset_policy_config(_: Admin) -> PolicyConfig:
    """Put the six thresholds back to the values the project ships with."""
    with store.lock:
        for mode, (lexical, llm) in store.FACTORY_THRESHOLDS.items():
            store.set_thresholds(mode, lexical, llm, persist=False)
        store.save_settings()
        return PolicyConfig(thinking=store.engine.thinking, modes=store.ordered_policies())
