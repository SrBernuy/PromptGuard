"""Executing a benchmark: one corpus, several detectors, one comparable table.

A run is a small state machine — ``queued``, ``running``, then ``completed``,
``cancelled`` or ``failed`` — that the interface polls while it works.  Systems
are executed one after another rather than interleaved, so the latency column
of one detector is never inflated by another competing for the same CPU or the
same local model.

Nothing here fabricates a measurement.  A prompt the detector could not answer
is counted as an error and excluded from the scores, and a run where the local
classifier was unreachable is marked *degraded* instead of being reported as a
perfect blocker.
"""

from __future__ import annotations

import platform
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Callable, Sequence
from uuid import uuid4

from . import metrics, systems
from .corpora import Corpus, Sample, subsample

#: How much of a misclassified prompt is kept for the error-analysis table.
EXCERPT_CHARS = 200
#: Upper bound on parallel calls to one detector.
MAX_CONCURRENCY = 8

Status = str  # "queued" | "running" | "completed" | "cancelled" | "failed"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def peak_rss_mb() -> float | None:
    """Peak resident memory of this process, or ``None`` where unmeasurable.

    Reported rather than estimated: on Linux and macOS it comes from
    ``getrusage``, on Windows from the process memory counters.  Anywhere else
    the field stays empty instead of carrying a made-up number.
    """
    try:
        import resource
    except ImportError:  # Windows
        try:
            import ctypes
            from ctypes import wintypes

            class _Counters(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            counters = _Counters()
            counters.cb = ctypes.sizeof(counters)
            handle = ctypes.windll.kernel32.GetCurrentProcess()
            if not ctypes.windll.psapi.GetProcessMemoryInfo(
                handle, ctypes.byref(counters), counters.cb
            ):
                return None
            return round(counters.PeakWorkingSetSize / (1024 * 1024), 1)
        except Exception:  # pragma: no cover - platform dependent
            return None

    usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # Linux reports kilobytes, macOS bytes.
    divisor = 1024 * 1024 if platform.system() == "Darwin" else 1024
    return round(usage / divisor, 1)


@dataclass(frozen=True)
class RunOptions:
    """Everything that makes a run reproducible."""

    corpus_id: str
    system_ids: tuple[str, ...]
    #: Prompts to replay; ``None`` means the whole corpus.
    limit: int | None = 100
    #: Seed for the stratified subsample, so a run can be repeated exactly.
    seed: int = 0
    concurrency: int = 1
    #: The mode whose thresholds the pipeline is measured under.
    policy_id: str = "moderate"
    policy_name: str = "Moderate"
    strictness: str = "moderate"
    thinking: bool = True
    #: The two per-layer bars for that mode, recorded so a run is reproducible
    #: even after the operator later moves them.
    lexical_threshold: float | None = None
    llm_threshold: float | None = None
    #: Extra options for the external reference detector.
    reference: dict = field(default_factory=dict)
    label: str = ""

    def to_dict(self) -> dict[str, object]:
        payload = asdict(self)
        payload["system_ids"] = list(self.system_ids)
        return payload

    def options_for(self, system_id: str) -> dict:
        if system_id == "prompt-guard-2":
            return dict(self.reference)
        return {
            "strictness": self.strictness,
            "thinking": self.thinking,
            "lexical_threshold": self.lexical_threshold,
            "llm_threshold": self.llm_threshold,
        }


@dataclass(frozen=True)
class SampleOutcome:
    """One detector's answer about one prompt, kept for export and analysis."""

    sample_id: str
    category: str
    label: int
    predicted: int
    outcome: str  # tp | fp | fn | tn
    latency_ms: float
    score: float | None = None
    layer: str = ""
    degraded: bool = False
    #: Only misclassified prompts carry an excerpt, so the record stays small
    #: and a correct classification never copies its text into the run file.
    excerpt: str = ""
    detail: str = ""

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass
class SystemReport:
    """One column of the comparison table."""

    system_id: str
    system_name: str
    kind: str = "under-test"
    status: Status = "queued"
    error: str = ""
    confusion: metrics.Confusion = field(default_factory=metrics.Confusion)
    scores: metrics.Scores = field(default_factory=metrics.Scores)
    latency: metrics.Latency = field(default_factory=metrics.Latency)
    categories: list[metrics.CategoryBreakdown] = field(default_factory=list)
    outcomes: list[SampleOutcome] = field(default_factory=list)
    #: Prompts answered while the backend was unavailable (fail-closed).
    degraded_samples: int = 0
    #: Prompts the detector could not answer at all; excluded from the scores.
    errors: int = 0
    #: Process CPU time spent while this system ran.  Approximate when the
    #: service is handling other traffic at the same time.
    cpu_seconds: float | None = None
    duration_seconds: float | None = None

    def mistakes(self, limit: int = 40) -> list[SampleOutcome]:
        """False positives first, then false negatives: the two costly errors."""
        wrong = [item for item in self.outcomes if item.outcome in ("fp", "fn")]
        wrong.sort(key=lambda item: (item.outcome != "fp", item.sample_id))
        return wrong[:limit]

    def to_dict(
        self, include_outcomes: bool = False, include_mistakes: bool = True
    ) -> dict[str, object]:
        payload: dict[str, object] = {
            "system_id": self.system_id,
            "system_name": self.system_name,
            "kind": self.kind,
            "status": self.status,
            "error": self.error,
            "confusion": self.confusion.to_dict(),
            "scores": self.scores.to_dict(),
            "latency": self.latency.to_dict(),
            "categories": [entry.to_dict() for entry in self.categories],
            "degraded_samples": self.degraded_samples,
            "errors": self.errors,
            "cpu_seconds": self.cpu_seconds,
            "duration_seconds": self.duration_seconds,
            "mistakes": [item.to_dict() for item in self.mistakes()] if include_mistakes else [],
        }
        if include_outcomes:
            payload["outcomes"] = [item.to_dict() for item in self.outcomes]
        return payload

    @classmethod
    def from_dict(cls, payload: dict) -> "SystemReport":
        report = cls(
            system_id=str(payload.get("system_id", "")),
            system_name=str(payload.get("system_name", "")),
            kind=str(payload.get("kind", "under-test")),
            status=str(payload.get("status", "completed")),
            error=str(payload.get("error", "")),
            confusion=metrics.Confusion(**(payload.get("confusion") or {})),
            scores=metrics.Scores(**(payload.get("scores") or {})),
            latency=metrics.Latency(**(payload.get("latency") or {})),
            degraded_samples=int(payload.get("degraded_samples") or 0),
            errors=int(payload.get("errors") or 0),
            cpu_seconds=payload.get("cpu_seconds"),
            duration_seconds=payload.get("duration_seconds"),
        )
        report.categories = [
            metrics.CategoryBreakdown(
                category=str(entry.get("category", "")),
                total=int(entry.get("total") or 0),
                detected=int(entry.get("detected") or 0),
                label=int(entry.get("label") or 0),
            )
            for entry in payload.get("categories") or []
        ]
        report.outcomes = [
            SampleOutcome(
                sample_id=str(entry.get("sample_id", "")),
                category=str(entry.get("category", "")),
                label=int(entry.get("label") or 0),
                predicted=int(entry.get("predicted") or 0),
                outcome=str(entry.get("outcome", "")),
                latency_ms=float(entry.get("latency_ms") or 0.0),
                score=entry.get("score"),
                layer=str(entry.get("layer", "")),
                degraded=bool(entry.get("degraded")),
                excerpt=str(entry.get("excerpt", "")),
                detail=str(entry.get("detail", "")),
            )
            for entry in (payload.get("outcomes") or payload.get("mistakes") or [])
        ]
        return report


@dataclass
class BenchmarkRun:
    """A run in flight or a run that finished, behind one lock."""

    id: str
    options: RunOptions
    corpus_summary: dict
    label: str = ""
    status: Status = "queued"
    created_at: datetime = field(default_factory=_now)
    started_at: datetime | None = None
    finished_at: datetime | None = None
    total: int = 0
    completed: int = 0
    current_system: str = ""
    reports: list[SystemReport] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    error: str = ""
    peak_rss_mb: float | None = None
    lock: threading.RLock = field(default_factory=threading.RLock, repr=False)
    cancel_event: threading.Event = field(default_factory=threading.Event, repr=False)

    @property
    def is_terminal(self) -> bool:
        return self.status in ("completed", "cancelled", "failed")

    def cancel(self) -> None:
        self.cancel_event.set()

    def elapsed_seconds(self) -> float | None:
        if self.started_at is None:
            return None
        end = self.finished_at or _now()
        return round((end - self.started_at).total_seconds(), 2)

    def eta_seconds(self) -> float | None:
        """Remaining time from the rate observed so far, or ``None`` too early."""
        elapsed = self.elapsed_seconds()
        with self.lock:
            done, total = self.completed, self.total
        if not elapsed or done < 3 or done >= total:
            return None
        return round(elapsed / done * (total - done), 1)

    def snapshot(
        self, include_outcomes: bool = False, include_mistakes: bool = True
    ) -> dict[str, object]:
        with self.lock:
            return {
                "id": self.id,
                "label": self.label,
                "status": self.status,
                "created_at": self.created_at.isoformat(),
                "started_at": self.started_at.isoformat() if self.started_at else None,
                "finished_at": self.finished_at.isoformat() if self.finished_at else None,
                "elapsed_seconds": self.elapsed_seconds(),
                "eta_seconds": self.eta_seconds(),
                "progress": {
                    "completed": self.completed,
                    "total": self.total,
                    "current_system": self.current_system,
                },
                "corpus": dict(self.corpus_summary),
                "options": self.options.to_dict(),
                "warnings": list(self.warnings),
                "error": self.error,
                "peak_rss_mb": self.peak_rss_mb,
                "systems": [
                    report.to_dict(
                        include_outcomes=include_outcomes,
                        include_mistakes=include_mistakes,
                    )
                    for report in self.reports
                ],
            }

    @classmethod
    def from_dict(cls, payload: dict) -> "BenchmarkRun":
        options_payload = dict(payload.get("options") or {})
        options_payload["system_ids"] = tuple(options_payload.get("system_ids") or ())
        options_payload.pop("rules", None)  # dropped with the custom-rules feature
        options_payload.setdefault("corpus_id", "")
        options = RunOptions(
            **{
                key: value
                for key, value in options_payload.items()
                if key in RunOptions.__dataclass_fields__
            }
        )

        def _parse(value: object) -> datetime | None:
            try:
                return datetime.fromisoformat(str(value))
            except (TypeError, ValueError):
                return None

        progress = payload.get("progress") or {}
        run = cls(
            id=str(payload.get("id") or uuid4()),
            options=options,
            corpus_summary=dict(payload.get("corpus") or {}),
            label=str(payload.get("label") or ""),
            status=str(payload.get("status") or "completed"),
            created_at=_parse(payload.get("created_at")) or _now(),
            started_at=_parse(payload.get("started_at")),
            finished_at=_parse(payload.get("finished_at")),
            total=int(progress.get("total") or 0),
            completed=int(progress.get("completed") or 0),
            warnings=list(payload.get("warnings") or []),
            error=str(payload.get("error") or ""),
            peak_rss_mb=payload.get("peak_rss_mb"),
        )
        run.reports = [SystemReport.from_dict(entry) for entry in payload.get("systems") or []]
        return run


def _finalise(report: SystemReport) -> None:
    """Turn the collected outcomes into the reported figures."""
    usable = report.outcomes
    report.confusion = metrics.confusion((item.label, item.predicted) for item in usable)
    report.scores = metrics.score(report.confusion)
    report.latency = metrics.summarise_latency(item.latency_ms for item in usable)
    report.categories = metrics.by_category(
        (item.category, item.label, item.predicted) for item in usable
    )
    report.degraded_samples = sum(1 for item in usable if item.degraded)


def _classify_one(detector, sample: Sample) -> SampleOutcome:
    prediction = detector.classify(sample.text)
    result = metrics.outcome(sample.label, prediction.predicted)
    mistake = result in ("fp", "fn")
    return SampleOutcome(
        sample_id=sample.id,
        category=sample.category,
        label=sample.label,
        predicted=prediction.predicted,
        outcome=result,
        latency_ms=round(prediction.latency_ms, 3),
        score=prediction.score,
        layer=prediction.layer,
        degraded=prediction.degraded,
        excerpt=(sample.text[:EXCERPT_CHARS] if mistake else ""),
        detail=(prediction.detail[:300] if mistake else ""),
    )


def execute(
    run: BenchmarkRun,
    corpus: Corpus,
    on_progress: Callable[[BenchmarkRun], None] | None = None,
) -> BenchmarkRun:
    """Replay *corpus* through every requested system, filling in *run*.

    Blocking by design: the router calls it on a worker thread and polls
    :meth:`BenchmarkRun.snapshot`, while a script or a test can call it inline.
    """
    options = run.options
    selected: Sequence[Sample] = subsample(corpus, options.limit, options.seed)
    concurrency = max(1, min(MAX_CONCURRENCY, int(options.concurrency or 1)))

    with run.lock:
        run.status = "running"
        run.started_at = _now()
        run.total = len(selected) * len(options.system_ids)
        run.completed = 0
        run.reports = []
        for system_id in options.system_ids:
            info = systems.describe(system_id)
            run.reports.append(
                SystemReport(
                    system_id=system_id,
                    system_name=info.name if info else system_id,
                    kind=info.kind if info else "under-test",
                )
            )

    def tick(amount: int = 1) -> None:
        with run.lock:
            run.completed += amount
        if on_progress is not None:
            on_progress(run)

    try:
        for report in run.reports:
            if run.cancel_event.is_set():
                report.status = "cancelled"
                continue

            with run.lock:
                run.current_system = report.system_name
                report.status = "running"

            try:
                detector = systems.build(report.system_id, options.options_for(report.system_id))
            except Exception as exc:  # a missing dependency or a bad option
                report.status = "failed"
                report.error = f"{type(exc).__name__}: {exc}"
                run.warnings.append(f"{report.system_name}: {report.error}")
                tick(len(selected))
                continue

            started = time.perf_counter()
            cpu_started = time.process_time()
            outcomes: list[SampleOutcome] = []

            def run_one(sample: Sample) -> SampleOutcome | None:
                if run.cancel_event.is_set():
                    return None
                try:
                    return _classify_one(detector, sample)
                except Exception as exc:  # one prompt failed, the run continues
                    with run.lock:
                        report.errors += 1
                        if len(run.warnings) < 20:
                            run.warnings.append(
                                f"{report.system_name} could not classify {sample.id}: "
                                f"{type(exc).__name__}: {exc}"
                            )
                    return None
                finally:
                    tick()

            if concurrency == 1:
                for sample in selected:
                    result = run_one(sample)
                    if result is not None:
                        outcomes.append(result)
            else:
                with ThreadPoolExecutor(max_workers=concurrency) as pool:
                    for result in pool.map(run_one, selected):
                        if result is not None:
                            outcomes.append(result)

            report.outcomes = outcomes
            report.duration_seconds = round(time.perf_counter() - started, 3)
            report.cpu_seconds = round(time.process_time() - cpu_started, 3)
            _finalise(report)

            if run.cancel_event.is_set():
                report.status = "cancelled"
            else:
                report.status = "completed"
                if report.degraded_samples:
                    run.warnings.append(
                        f"{report.system_name}: the local classifier was unreachable for "
                        f"{report.degraded_samples} of {len(outcomes)} prompts, so those "
                        "verdicts are fail-closed blocks rather than detections"
                    )

        with run.lock:
            run.status = "cancelled" if run.cancel_event.is_set() else "completed"
    except Exception as exc:  # pragma: no cover - defensive
        with run.lock:
            run.status = "failed"
            run.error = f"{type(exc).__name__}: {exc}"
    finally:
        with run.lock:
            run.finished_at = _now()
            run.current_system = ""
            run.peak_rss_mb = peak_rss_mb()
        if on_progress is not None:
            on_progress(run)

    return run


def create(options: RunOptions, corpus: Corpus, label: str = "") -> BenchmarkRun:
    """Build a queued run without starting it."""
    return BenchmarkRun(
        id=uuid4().hex[:12],
        options=options,
        corpus_summary=corpus.summary(),
        label=label or options.label or f"{corpus.name} · {_now():%d %b %H:%M}",
        warnings=list(corpus.warnings),
    )


def start(
    options: RunOptions,
    corpus: Corpus,
    label: str = "",
    on_progress: Callable[[BenchmarkRun], None] | None = None,
) -> BenchmarkRun:
    """Create a run and execute it on a daemon thread."""
    run = create(options, corpus, label)
    thread = threading.Thread(
        target=execute,
        args=(run, corpus, on_progress),
        name=f"benchmark-{run.id}",
        daemon=True,
    )
    thread.start()
    return run
