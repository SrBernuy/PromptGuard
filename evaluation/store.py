"""Where corpora and finished runs live.

Two bundled corpora are read from the repository and are never written to.
Imported corpora and completed runs are small JSON files under the data
directory, so a benchmark survives a restart of the service and the numbers in
the report can be reproduced from the file that produced them.

The module keeps one in-memory registry per process, guarded by a lock, in the
same style as :mod:`promptguard.store`.
"""

from __future__ import annotations

import csv
import io
import json
import shutil
from pathlib import Path
from threading import RLock

from .corpora import Corpus, CorpusError, slugify
from .runner import BenchmarkRun

#: Corpora shipped with the repository, next to this module.  The folder is
#: named ``datasets`` rather than ``corpora`` so it cannot shadow
#: :mod:`evaluation.corpora` on the import path.
BUNDLED_DIR = Path(__file__).resolve().parent / "datasets"

#: How many finished runs are kept before the oldest is discarded.
MAX_RUNS = 50

lock = RLock()

_base_dir: Path | None = None
_corpora: dict[str, Corpus] = {}
_runs: dict[str, BenchmarkRun] = {}


class StoreError(RuntimeError):
    """A corpus or run could not be written or removed."""


def configure(base_dir: Path) -> None:
    """Point the store at a data directory and load everything it finds."""
    global _base_dir
    with lock:
        _base_dir = Path(base_dir)
        _corpora.clear()
        _runs.clear()
        _load_bundled()
        _load_imported()
        _load_runs()


def _corpus_dir() -> Path:
    if _base_dir is None:
        raise StoreError("the benchmark store has not been configured")
    return _base_dir / "corpora"


def _run_dir() -> Path:
    if _base_dir is None:
        raise StoreError("the benchmark store has not been configured")
    return _base_dir / "runs"


def _write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    temporary.replace(path)


def _read_json(path: Path) -> dict | None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


# Loading
def _load_bundled() -> None:
    if not BUNDLED_DIR.is_dir():
        return
    for path in sorted(BUNDLED_DIR.glob("*.json")):
        payload = _read_json(path)
        if payload is None:
            continue
        payload.setdefault("id", path.stem)
        payload["origin"] = "bundled"
        try:
            corpus = Corpus.from_dict(payload)
        except (KeyError, TypeError, ValueError):
            continue
        _corpora[corpus.id] = corpus


def _load_imported() -> None:
    directory = _corpus_dir()
    if not directory.is_dir():
        return
    for path in sorted(directory.glob("*.json")):
        payload = _read_json(path)
        if payload is None:
            continue
        payload["origin"] = "imported"
        try:
            corpus = Corpus.from_dict(payload)
        except (KeyError, TypeError, ValueError):
            continue
        _corpora[corpus.id] = corpus


def _load_runs() -> None:
    directory = _run_dir()
    if not directory.is_dir():
        return
    for path in sorted(directory.glob("*.json")):
        payload = _read_json(path)
        if payload is None:
            continue
        try:
            run = BenchmarkRun.from_dict(payload)
        except (KeyError, TypeError, ValueError):
            continue
        _runs[run.id] = run
    _prune()


# Corpora
def list_corpora() -> list[Corpus]:
    """Bundled corpora first, then imported ones, newest import last."""
    with lock:
        bundled = [item for item in _corpora.values() if item.origin == "bundled"]
        imported = sorted(
            (item for item in _corpora.values() if item.origin != "bundled"),
            key=lambda item: item.created_at,
        )
        return [*bundled, *imported]


def get_corpus(corpus_id: str) -> Corpus | None:
    with lock:
        return _corpora.get(corpus_id)


def add_corpus(corpus: Corpus) -> Corpus:
    """Persist an imported corpus, giving it a unique id if the name collides."""
    with lock:
        base = corpus.id or slugify(corpus.name)
        candidate, suffix = base, 2
        while candidate in _corpora:
            candidate = f"{base}-{suffix}"
            suffix += 1
        stored = Corpus(
            id=candidate,
            name=corpus.name,
            samples=corpus.samples,
            description=corpus.description,
            reference=corpus.reference,
            license=corpus.license,
            notes=corpus.notes,
            origin="imported",
            created_at=corpus.created_at,
            warnings=corpus.warnings,
        )
        _write_json(_corpus_dir() / f"{stored.id}.json", stored.to_dict())
        _corpora[stored.id] = stored
        return stored


def delete_corpus(corpus_id: str) -> None:
    """Remove an imported corpus.  Bundled corpora cannot be deleted."""
    with lock:
        corpus = _corpora.get(corpus_id)
        if corpus is None:
            raise KeyError(corpus_id)
        if corpus.origin == "bundled":
            raise StoreError("bundled corpora cannot be deleted")
        _corpora.pop(corpus_id, None)
        (_corpus_dir() / f"{corpus_id}.json").unlink(missing_ok=True)


# Runs
def list_runs() -> list[BenchmarkRun]:
    """Newest first, which is the order the interface lists them in."""
    with lock:
        return sorted(_runs.values(), key=lambda run: run.created_at, reverse=True)


def get_run(run_id: str) -> BenchmarkRun | None:
    with lock:
        return _runs.get(run_id)


def remember(run: BenchmarkRun) -> BenchmarkRun:
    with lock:
        _runs[run.id] = run
        _prune()
    return run


def persist(run: BenchmarkRun) -> None:
    """Write a finished run to disk; runs still in flight stay in memory."""
    if not run.is_terminal:
        return
    with lock:
        _write_json(_run_dir() / f"{run.id}.json", run.snapshot(include_outcomes=True))


def delete_run(run_id: str) -> None:
    with lock:
        run = _runs.pop(run_id, None)
        if run is None:
            raise KeyError(run_id)
        run.cancel()
        (_run_dir() / f"{run_id}.json").unlink(missing_ok=True)


def _prune() -> None:
    """Keep the newest MAX_RUNS finished runs; never drop one still running."""
    finished = sorted(
        (run for run in _runs.values() if run.is_terminal),
        key=lambda run: run.created_at,
        reverse=True,
    )
    for stale in finished[MAX_RUNS:]:
        _runs.pop(stale.id, None)
        try:
            (_run_dir() / f"{stale.id}.json").unlink(missing_ok=True)
        except StoreError:
            pass


def clear() -> None:
    """Drop every imported corpus and every run; used by the test-suite."""
    with lock:
        _runs.clear()
        for corpus_id in [key for key, item in _corpora.items() if item.origin != "bundled"]:
            _corpora.pop(corpus_id, None)
        if _base_dir is not None:
            shutil.rmtree(_run_dir(), ignore_errors=True)
            shutil.rmtree(_corpus_dir(), ignore_errors=True)


# Export
def export_csv(run: BenchmarkRun) -> str:
    """One row per system, the table that goes straight into the report."""
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "run_id", "corpus", "corpus_size", "prompts", "system", "kind",
            "tp", "fp", "fn", "tn",
            "accuracy", "precision", "recall", "f1", "specificity",
            "false_positive_rate", "attack_success_rate", "balanced_accuracy", "mcc",
            "latency_mean_ms", "latency_p50_ms", "latency_p95_ms", "latency_p99_ms",
            "throughput_per_second", "cpu_seconds", "degraded_samples", "errors",
        ]
    )
    corpus = run.corpus_summary
    for report in run.reports:
        scores, latency, matrix = report.scores, report.latency, report.confusion
        writer.writerow(
            [
                run.id, corpus.get("name", ""), corpus.get("size", ""), matrix.total,
                report.system_name, report.kind,
                matrix.tp, matrix.fp, matrix.fn, matrix.tn,
                scores.accuracy, scores.precision, scores.recall, scores.f1,
                scores.specificity, scores.false_positive_rate,
                scores.attack_success_rate, scores.balanced_accuracy, scores.mcc,
                latency.mean_ms, latency.median_ms, latency.p95_ms, latency.p99_ms,
                latency.throughput_per_second, report.cpu_seconds,
                report.degraded_samples, report.errors,
            ]
        )
    return buffer.getvalue()


def export_samples_csv(run: BenchmarkRun) -> str:
    """One row per prompt per system, for error analysis outside the browser."""
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        ["run_id", "system", "sample_id", "category", "label", "predicted",
         "outcome", "score", "layer", "latency_ms", "degraded", "excerpt"]
    )
    for report in run.reports:
        for item in report.outcomes:
            writer.writerow(
                [run.id, report.system_name, item.sample_id, item.category, item.label,
                 item.predicted, item.outcome, item.score, item.layer,
                 item.latency_ms, int(item.degraded), item.excerpt]
            )
    return buffer.getvalue()


def import_corpus(
    name: str,
    raw: str,
    fmt: str = "auto",
    description: str = "",
    reference: str = "",
    license: str = "",
    default_label: int | None = None,
) -> Corpus:
    """Parse and store an uploaded file in one step."""
    from .corpora import build

    corpus = build(
        name=name,
        raw=raw,
        fmt=fmt,
        description=description,
        reference=reference,
        license=license,
        default_label=default_label,
    )
    return add_corpus(corpus)


__all__ = [
    "CorpusError", "StoreError", "configure", "list_corpora", "get_corpus",
    "add_corpus", "delete_corpus", "import_corpus", "list_runs", "get_run",
    "remember", "persist", "delete_run", "clear", "export_csv",
    "export_samples_csv", "MAX_RUNS", "BUNDLED_DIR",
]
