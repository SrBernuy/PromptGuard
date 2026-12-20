"""Process-wide state.

Verdicts stay in memory; accounts, UI settings and the three screening modes
are mirrored to small JSON files so they survive a restart.  Every mutation
goes through :data:`lock`, and the dictionaries are module-level so a single
Uvicorn worker sees one consistent view.
"""

from __future__ import annotations

import json
import logging
from threading import RLock
from typing import Iterable

from main import DEFAULT_THRESHOLDS, MODE_RULES

from . import config
from .schemas import ClassificationResult, EngineSettings, Policy, VisibilitySettings

lock = RLock()

#: Display names for the three fixed modes.  There is no fourth, and none of
#: these can be created or removed: they are the product's vocabulary, not
#: user data.  ``policies`` is keyed by mode id, which is also the strictness.
MODE_NAMES: dict[str, str] = {
    "strict": "Strict",
    "moderate": "Moderate",
    "lax": "Lax",
}
#: The order the interface shows them in: most permissive to most aggressive.
MODE_ORDER: tuple[str, ...] = ("lax", "moderate", "strict")
#: The pairs the project ships with, for the "restore defaults" action.
FACTORY_THRESHOLDS: dict[str, tuple[float, float]] = dict(DEFAULT_THRESHOLDS)


def _factory_policies() -> dict[str, Policy]:
    return {
        mode: Policy(
            id=mode,
            name=MODE_NAMES[mode],
            rule=MODE_RULES[mode],
            lexical_threshold=DEFAULT_THRESHOLDS[mode][0],
            llm_threshold=DEFAULT_THRESHOLDS[mode][1],
        )
        for mode in MODE_ORDER
    }


policies: dict[str, Policy] = _factory_policies()
engine = EngineSettings()
results: dict[str, ClassificationResult] = {}

#: ``username -> {"password_hash": str, "role": str}``
users: dict[str, dict[str, str]] = {}

visibility = VisibilitySettings()


# JSON persistence
def _write_json(path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    temporary.replace(path)


def _read_json(path) -> dict | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def save_users() -> None:
    with lock:
        _write_json(config.USERS_FILE, {"users": users})


def save_settings() -> None:
    """Persist everything on the two settings screens in one file."""
    with lock:
        _write_json(
            config.SETTINGS_FILE,
            {
                "visibility": visibility.model_dump(),
                "engine": engine.model_dump(),
                "thresholds": {
                    mode: {
                        "lexical_threshold": policy.lexical_threshold,
                        "llm_threshold": policy.llm_threshold,
                    }
                    for mode, policy in policies.items()
                },
            },
        )


def load_state() -> None:
    """Load accounts and settings, seeding the two demo accounts on first run."""
    from .security import hash_password  # imported late to avoid a cycle

    with lock:
        stored_users = _read_json(config.USERS_FILE) or {}
        loaded = stored_users.get("users") if isinstance(stored_users, dict) else None
        if isinstance(loaded, dict) and loaded:
            users.clear()
            users.update(
                {
                    name: {
                        "password_hash": str(entry.get("password_hash", "")),
                        "role": "admin" if entry.get("role") == "admin" else "user",
                    }
                    for name, entry in loaded.items()
                    if isinstance(entry, dict)
                }
            )
        if not users:
            users.update(
                {
                    config.SEED_ADMIN_USERNAME: {
                        "password_hash": hash_password(config.SEED_ADMIN_PASSWORD),
                        "role": "admin",
                    },
                    config.SEED_USER_USERNAME: {
                        "password_hash": hash_password(config.SEED_USER_PASSWORD),
                        "role": "user",
                    },
                }
            )
            save_users()
            if config.SEED_ADMIN_PASSWORD == config.DEFAULT_ADMIN_PASSWORD:
                logging.getLogger("promptguard").warning(
                    "Created the demo accounts with their default passwords. Change them "
                    "before exposing the service beyond this machine."
                )

        stored_settings = _read_json(config.SETTINGS_FILE) or {}
        if not isinstance(stored_settings, dict):
            stored_settings = {}

        raw = stored_settings.get("visibility")
        if isinstance(raw, dict):
            try:
                set_visibility(VisibilitySettings(**raw), persist=False)
            except (TypeError, ValueError):
                pass

        raw_engine = stored_settings.get("engine")
        if isinstance(raw_engine, dict):
            try:
                set_engine(EngineSettings(**raw_engine), persist=False)
            except (TypeError, ValueError):
                pass

        # Thresholds are restored per mode, and a mode whose saved values are
        # unusable simply keeps its factory pair rather than failing the boot.
        raw_thresholds = stored_settings.get("thresholds")
        if isinstance(raw_thresholds, dict):
            for mode, values in raw_thresholds.items():
                if mode not in policies or not isinstance(values, dict):
                    continue
                try:
                    policies[mode] = policies[mode].model_copy(
                        update={
                            "lexical_threshold": float(values["lexical_threshold"]),
                            "llm_threshold": float(values["llm_threshold"]),
                        }
                    )
                except (KeyError, TypeError, ValueError):
                    continue


# Accessors
def set_visibility(settings: VisibilitySettings, persist: bool = True) -> VisibilitySettings:
    global visibility
    with lock:
        visibility = settings
        if persist:
            save_settings()
        return visibility


def set_engine(settings: EngineSettings, persist: bool = True) -> EngineSettings:
    global engine
    with lock:
        engine = settings
        if persist:
            save_settings()
        return engine


def set_thresholds(mode: str, lexical: float, llm: float, persist: bool = True) -> Policy:
    """Move one mode's two bars.  The mode itself is never created here."""
    with lock:
        if mode not in policies:
            raise KeyError(mode)
        policies[mode] = policies[mode].model_copy(
            update={"lexical_threshold": float(lexical), "llm_threshold": float(llm)}
        )
        if persist:
            save_settings()
        return policies[mode]


def ordered_policies() -> list[Policy]:
    with lock:
        return [policies[mode] for mode in MODE_ORDER if mode in policies]


def remember(result: ClassificationResult) -> None:
    """Store a verdict, discarding the oldest once the history is full."""
    with lock:
        results[result.id] = result
        overflow = len(results) - config.MAX_RESULT_HISTORY
        if overflow > 0:
            for stale in sorted(results.values(), key=lambda item: item.created_at)[:overflow]:
                results.pop(stale.id, None)


def recent_results(limit: int = 50) -> list[ClassificationResult]:
    with lock:
        ordered: Iterable[ClassificationResult] = sorted(
            results.values(), key=lambda item: item.created_at, reverse=True
        )
        return list(ordered)[:limit]


def reset() -> None:
    """Clear the volatile state and restore factory thresholds; for tests."""
    global engine
    with lock:
        results.clear()
        policies.clear()
        policies.update(_factory_policies())
        engine = EngineSettings()
