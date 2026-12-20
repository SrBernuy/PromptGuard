"""Application factory: wires the routers and serves the web interface."""

from __future__ import annotations

import logging
import sys
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

from evaluation import store as evaluation_store

from . import config, store
from .routers import analysis, auth, benchmarks, policies, stats, visibility

DESCRIPTION = """
Hybrid lexical + semantic screening for prompt-injection attempts.

* `POST /analyses` classifies a prompt; `GET /stats` exposes counters.
* `POST /benchmarks/runs` replays a labelled corpus through the pipeline and
  the comparison detectors, and reports precision, recall, ASR and latency.
* Administration (policies, visibility, benchmarking) accepts
  either an admin session token (`Authorization: Bearer …`) or the flat
  `X-API-Key`.
* The web interface lives at [`/app`](/app/).
"""


def configure_logging() -> None:
    """Emit the audit trail as one JSON object per line (RU-F05)."""
    audit = logging.getLogger("promptguard.audit")
    if not audit.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(logging.Formatter("%(message)s"))
        audit.addHandler(handler)
    audit.setLevel(logging.INFO)
    audit.propagate = False


def load_everything() -> None:
    """Accounts and settings, then the bundled corpora and any saved runs."""
    store.load_state()
    evaluation_store.configure(config.BENCHMARK_DIR)


@asynccontextmanager
async def lifespan(_: FastAPI):
    configure_logging()
    load_everything()
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title="Prompt Guard API",
        version="2.1.0",
        description=DESCRIPTION,
        lifespan=lifespan,
    )

    for router in (
        auth.router,
        analysis.router,
        policies.router,
        visibility.router,
        stats.router,
        benchmarks.router,
    ):
        app.include_router(router)

    @app.get("/", tags=["service"])
    def service_info(request: Request):
        """Service metadata, or a redirect to the UI for a browser."""
        if "text/html" in request.headers.get("accept", ""):
            return RedirectResponse(url="/app/")
        return {
            "name": app.title,
            "version": app.version,
            "interface": "/app/",
            "documentation": "/docs",
            "openapi": "/openapi.json",
        }

    if config.WEB_DIR.is_dir():
        app.mount("/app", StaticFiles(directory=config.WEB_DIR, html=True), name="web")

    # The state is also loaded eagerly so ``TestClient`` usage without the
    # lifespan context still sees the seeded accounts and saved settings.
    configure_logging()
    load_everything()
    return app
