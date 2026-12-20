"""Evaluation and benchmarking over the REST API (OE6).

The harness itself lives in :mod:`evaluation` and knows nothing about HTTP.
This router is the thin layer that lets the Benchmark view drive it: list and
import corpora, start a run, watch it progress, read the comparison and
download the numbers.

Every route is administrative.  A run replays a corpus through the live
pipeline, so it is as expensive as the traffic it simulates and only one may be
in flight at a time.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Response, status

from evaluation import corpora as corpora_module
from evaluation import runner as runner_module
from evaluation import store as evaluation_store
from evaluation import systems as systems_module

from .. import config, store
from ..schemas import (
    BenchmarkRunOut,
    BenchmarkRunRequest,
    CorpusImport,
    CorpusSampleOut,
    CorpusSummary,
    SystemInfoOut,
)
from ..security import Admin

router = APIRouter(prefix="/benchmarks", tags=["benchmarking"])


def _corpus_or_404(corpus_id: str) -> corpora_module.Corpus:
    corpus = evaluation_store.get_corpus(corpus_id)
    if corpus is None:
        raise HTTPException(status_code=404, detail="Corpus not found")
    return corpus


def _run_or_404(run_id: str) -> runner_module.BenchmarkRun:
    run = evaluation_store.get_run(run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Benchmark run not found")
    return run


# Corpora
@router.get("/corpora", response_model=list[CorpusSummary])
def list_corpora(_: Admin) -> list[dict]:
    """Every corpus available to a run: the bundled ones first."""
    return [corpus.summary() for corpus in evaluation_store.list_corpora()]


@router.post("/corpora", response_model=CorpusSummary, status_code=201)
def import_corpus(payload: CorpusImport, _: Admin) -> dict:
    """Import a labelled corpus from JSON, JSON Lines or a delimited file.

    Field names are resolved leniently (``text``/``prompt``/``input``,
    ``label``/``is_injection``/``malicious``), and anything that could not be
    read comes back in ``warnings`` rather than being dropped silently.
    """
    if len(payload.content) > config.BENCHMARK_MAX_UPLOAD_CHARS:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=(
                "The file is larger than "
                f"{config.BENCHMARK_MAX_UPLOAD_CHARS // 1_000_000} MB. "
                "Subsample it before importing."
            ),
        )
    try:
        corpus = evaluation_store.import_corpus(
            name=payload.name,
            raw=payload.content,
            fmt=payload.format,
            description=payload.description,
            reference=payload.reference,
            license=payload.license,
            default_label=payload.default_label,
        )
    except corpora_module.CorpusError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return corpus.summary()


@router.get("/corpora/{corpus_id}/samples", response_model=list[CorpusSampleOut])
def preview_corpus(
    corpus_id: str, _: Admin, limit: int = Query(default=12, ge=1, le=100)
) -> list[dict]:
    """A truncated look at the material, so a corpus can be checked before use."""
    return corpora_module.preview(_corpus_or_404(corpus_id), limit=limit)


@router.delete("/corpora/{corpus_id}", status_code=204)
def delete_corpus(corpus_id: str, _: Admin) -> Response:
    try:
        evaluation_store.delete_corpus(corpus_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Corpus not found") from exc
    except evaluation_store.StoreError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return Response(status_code=204)


# Systems under test
@router.get("/systems", response_model=list[SystemInfoOut])
def list_systems(_: Admin) -> list[dict]:
    """The detectors that can be compared, and why one may be unavailable."""
    return [info.to_dict() for info in systems_module.catalog()]


# Runs
@router.get("/runs", response_model=list[BenchmarkRunOut])
def list_runs(_: Admin) -> list[dict]:
    """Newest first.  Metrics only: the per-prompt records stay behind the
    detail route, so the list stays small however many runs are kept."""
    return [
        run.snapshot(include_mistakes=False) for run in evaluation_store.list_runs()
    ]


@router.post("/runs", response_model=BenchmarkRunOut, status_code=202)
def start_run(request: BenchmarkRunRequest, _: Admin) -> dict:
    """Start a benchmark on a background thread and return it immediately.

    Only one run may be in flight: the semantic layer is a single local model,
    and two runs sharing it would measure each other's queueing rather than the
    pipeline.
    """
    corpus = _corpus_or_404(request.corpus_id)

    active = next(
        (run for run in evaluation_store.list_runs() if not run.is_terminal), None
    )
    if active is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"A benchmark is already running ({active.label}). Wait for it or cancel it.",
        )

    catalogue = {info.id: info for info in systems_module.catalog()}
    for system_id in request.system_ids:
        info = catalogue.get(system_id)
        if info is None:
            raise HTTPException(status_code=422, detail=f"Unknown system {system_id!r}")
        if not info.available:
            raise HTTPException(
                status_code=422,
                detail=f"{info.name} is unavailable: {info.unavailable_reason}",
            )

    with store.lock:
        policy = store.policies.get(request.policy_id)
        thinking = store.engine.thinking
    if policy is None:
        raise HTTPException(status_code=404, detail="Unknown screening mode")

    limit = request.limit
    if limit is not None:
        limit = min(limit, config.BENCHMARK_MAX_PROMPTS)

    options = runner_module.RunOptions(
        corpus_id=corpus.id,
        system_ids=tuple(dict.fromkeys(request.system_ids)),
        limit=limit,
        seed=request.seed,
        concurrency=request.concurrency,
        policy_id=policy.id,
        policy_name=policy.name,
        strictness=policy.id,
        thinking=thinking,
        lexical_threshold=policy.lexical_threshold,
        llm_threshold=policy.llm_threshold,
        reference={
            "threshold": request.reference_threshold,
            "model_id": request.reference_model or None,
        },
        label=request.label,
    )

    run = runner_module.start(
        options, corpus, label=request.label, on_progress=evaluation_store.persist
    )
    evaluation_store.remember(run)
    return run.snapshot()


@router.get("/runs/{run_id}", response_model=BenchmarkRunOut)
def get_run(run_id: str, _: Admin) -> dict:
    """Poll a run: progress while it works, the full comparison once it ends."""
    return _run_or_404(run_id).snapshot()


@router.post("/runs/{run_id}/cancel", response_model=BenchmarkRunOut)
def cancel_run(run_id: str, _: Admin) -> dict:
    """Ask a run to stop after the prompt it is currently classifying."""
    run = _run_or_404(run_id)
    if run.is_terminal:
        raise HTTPException(status_code=409, detail="That run has already finished")
    run.cancel()
    return run.snapshot()


@router.delete("/runs/{run_id}", status_code=204)
def delete_run(run_id: str, _: Admin) -> Response:
    try:
        evaluation_store.delete_run(run_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Benchmark run not found") from exc
    return Response(status_code=204)


@router.get("/runs/{run_id}/export")
def export_run(
    run_id: str,
    _: Admin,
    format: str = Query(default="json", pattern="^(json|csv|samples)$"),
) -> Response:
    """Download a run.

    ``json`` keeps every field, including each prediction, and is the archival
    form.  ``csv`` is one row per system: the comparison table.  ``samples`` is
    one row per prompt per system, for error analysis in a spreadsheet.
    """
    run = _run_or_404(run_id)
    stem = f"promptguard-benchmark-{run.id}"

    if format == "csv":
        body, media, name = evaluation_store.export_csv(run), "text/csv", f"{stem}.csv"
    elif format == "samples":
        body = evaluation_store.export_samples_csv(run)
        media, name = "text/csv", f"{stem}-samples.csv"
    else:
        import json as _json

        body = _json.dumps(run.snapshot(include_outcomes=True), indent=2, ensure_ascii=False)
        media, name = "application/json", f"{stem}.json"

    return Response(
        content=body,
        media_type=f"{media}; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )
