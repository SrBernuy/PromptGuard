"""Deployment settings resolved from the environment.

Everything is read lazily so tests and the web UI can change ``PROMPT_GUARD_*``
variables before the first request without re-importing the package.
"""

from __future__ import annotations

import os
from pathlib import Path

#: Repository root: the folder that contains ``api.py``, ``web/`` and ``data/``.
BASE_DIR = Path(__file__).resolve().parent.parent

#: Static single-page application served at ``/app``.
WEB_DIR = BASE_DIR / "web"

#: Small JSON files that must survive a restart (accounts, UI settings).
DATA_DIR = Path(os.getenv("PROMPT_GUARD_DATA_DIR") or BASE_DIR / "data")
USERS_FILE = DATA_DIR / "users.json"
SETTINGS_FILE = DATA_DIR / "settings.json"

#: How long a web session token stays valid, in seconds (default 12 hours).
SESSION_TTL_SECONDS = int(os.getenv("PROMPT_GUARD_SESSION_TTL") or 12 * 60 * 60)

#: Local OpenAI-compatible endpoint used by the semantic layer.
CLASSIFIER_URL = os.getenv(
    "PROMPT_GUARD_CLASSIFIER_URL", "http://127.0.0.1:1234/v1/chat/completions"
)

#: The in-memory history is bounded so a long-running service cannot grow
#: without limit.  Replace the store with a database for real deployments.
MAX_RESULT_HISTORY = int(os.getenv("PROMPT_GUARD_MAX_HISTORY") or 500)

#: Where imported benchmark corpora and finished runs are written (OE6).
BENCHMARK_DIR = Path(os.getenv("PROMPT_GUARD_BENCHMARK_DIR") or DATA_DIR / "benchmarks")

#: Upper bound on the prompts one run may replay, so a stray request cannot
#: queue days of local inference.
BENCHMARK_MAX_PROMPTS = int(os.getenv("PROMPT_GUARD_BENCHMARK_MAX_PROMPTS") or 5000)

#: Largest corpus file the import endpoint accepts, in characters.
BENCHMARK_MAX_UPLOAD_CHARS = int(
    os.getenv("PROMPT_GUARD_BENCHMARK_MAX_UPLOAD") or 8_000_000
)

#: Seed accounts written to ``users.json`` the first time the service starts.
SEED_ADMIN_USERNAME = os.getenv("PROMPT_GUARD_ADMIN_USERNAME", "admin")
DEFAULT_ADMIN_PASSWORD = "admin1234"
SEED_ADMIN_PASSWORD = os.getenv("PROMPT_GUARD_ADMIN_PASSWORD", DEFAULT_ADMIN_PASSWORD)
SEED_USER_USERNAME = os.getenv("PROMPT_GUARD_USER_USERNAME", "analyst")
SEED_USER_PASSWORD = os.getenv("PROMPT_GUARD_USER_PASSWORD", "analyst1234")


def admin_api_key() -> str | None:
    """Return the flat administration key, or ``None`` when unconfigured."""
    return os.getenv("PROMPT_GUARD_API_KEY") or None
