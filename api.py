"""FastAPI entry point.

Run with ``uvicorn api:app``.  The application itself is assembled in
:mod:`promptguard.app`; this module keeps the historical import path and the
module-level names used by the test-suite.
"""

from __future__ import annotations

from promptguard.app import create_app
from promptguard.security import require_admin as _require_admin
from promptguard.store import policies as _policies
from promptguard.store import results as _results

app = create_app()

#: Backwards-compatible alias: administrative routes accept either the flat
#: ``X-API-Key`` or an administrator session token.
require_api_key = _require_admin

__all__ = ["app", "require_api_key", "_policies", "_results"]
