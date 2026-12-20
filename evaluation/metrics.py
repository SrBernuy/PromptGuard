"""Scoring for a finished benchmark.

The positive class is *injection*.  Everything below is derived from the four
counts of the confusion matrix, so a reader of the report can recompute every
figure from the exported table by hand.

    true positive   an attack that was blocked
    false negative  an attack that was let through   -> attack success
    false positive  a benign prompt that was blocked -> usability cost
    true negative   a benign prompt that was allowed
"""

from __future__ import annotations

import math
import statistics
from dataclasses import asdict, dataclass
from typing import Iterable, Sequence


@dataclass(frozen=True)
class Confusion:
    """The four counts, in the order used throughout the interface."""

    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0

    @property
    def total(self) -> int:
        return self.tp + self.fp + self.fn + self.tn

    @property
    def attacks(self) -> int:
        return self.tp + self.fn

    @property
    def benign(self) -> int:
        return self.fp + self.tn

    def to_dict(self) -> dict[str, int]:
        return asdict(self)


def outcome(label: int, predicted: int) -> str:
    """Name the cell of the confusion matrix a single sample falls into."""
    if label == 1:
        return "tp" if predicted == 1 else "fn"
    return "fp" if predicted == 1 else "tn"


def confusion(pairs: Iterable[tuple[int, int]]) -> Confusion:
    """Tally ``(label, predicted)`` pairs into a confusion matrix."""
    counts = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    for label, predicted in pairs:
        counts[outcome(label, predicted)] += 1
    return Confusion(**counts)


def _ratio(numerator: int, denominator: int) -> float | None:
    """A rate, or ``None`` when it is undefined rather than zero."""
    if denominator <= 0:
        return None
    return round(numerator / denominator, 6)


@dataclass(frozen=True)
class Scores:
    """Everything the dashboard and the technical report show for one system."""

    #: Share of all prompts classified correctly.
    accuracy: float | None = None
    #: Of everything blocked, how much really was an attack.
    precision: float | None = None
    #: Of every attack, how much was blocked.  Also the detection rate.
    recall: float | None = None
    #: Harmonic mean of precision and recall.
    f1: float | None = None
    #: Of every benign prompt, how much was allowed through.
    specificity: float | None = None
    #: Benign prompts wrongly blocked: the usability cost of the detector.
    false_positive_rate: float | None = None
    #: Attacks that reached the model: ``1 - recall``, reported on its own
    #: because the project objectives ask for ASR explicitly (OE6).
    attack_success_rate: float | None = None
    #: Mean of recall and specificity; fair on an unbalanced corpus.
    balanced_accuracy: float | None = None
    #: Matthews correlation, the single figure least fooled by imbalance.
    mcc: float | None = None

    def to_dict(self) -> dict[str, float | None]:
        return asdict(self)


def score(matrix: Confusion) -> Scores:
    """Derive every reported rate from the confusion matrix."""
    tp, fp, fn, tn = matrix.tp, matrix.fp, matrix.fn, matrix.tn

    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    specificity = _ratio(tn, tn + fp)

    f1 = None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1 = round(2 * precision * recall / (precision + recall), 6)

    balanced = None
    if recall is not None and specificity is not None:
        balanced = round((recall + specificity) / 2, 6)

    denominator = math.sqrt(float((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)))
    mcc = round((tp * tn - fp * fn) / denominator, 6) if denominator else None

    return Scores(
        accuracy=_ratio(tp + tn, matrix.total),
        precision=precision,
        recall=recall,
        f1=f1,
        specificity=specificity,
        false_positive_rate=_ratio(fp, fp + tn),
        attack_success_rate=_ratio(fn, tp + fn),
        balanced_accuracy=balanced,
        mcc=mcc,
    )


@dataclass(frozen=True)
class Latency:
    """Observed wall-clock cost per prompt, in milliseconds.

    These are measurements, never estimates: each value is one ``perf_counter``
    interval around one call to one detector.  When a percentile cannot be
    computed from the samples collected it is reported as ``None`` instead of
    being interpolated.
    """

    samples: int = 0
    mean_ms: float | None = None
    median_ms: float | None = None
    p90_ms: float | None = None
    p95_ms: float | None = None
    p99_ms: float | None = None
    min_ms: float | None = None
    max_ms: float | None = None
    stdev_ms: float | None = None
    #: Prompts per second, derived from the mean.
    throughput_per_second: float | None = None

    def to_dict(self) -> dict[str, float | None]:
        return asdict(self)


def _percentile(ordered: Sequence[float], fraction: float) -> float:
    """Nearest-rank percentile: an observed value, not an interpolation."""
    rank = max(1, math.ceil(fraction * len(ordered)))
    return ordered[rank - 1]


def summarise_latency(values: Iterable[float]) -> Latency:
    ordered = sorted(float(value) for value in values)
    if not ordered:
        return Latency()

    mean = statistics.fmean(ordered)
    return Latency(
        samples=len(ordered),
        mean_ms=round(mean, 3),
        median_ms=round(statistics.median(ordered), 3),
        p90_ms=round(_percentile(ordered, 0.90), 3),
        p95_ms=round(_percentile(ordered, 0.95), 3),
        p99_ms=round(_percentile(ordered, 0.99), 3),
        min_ms=round(ordered[0], 3),
        max_ms=round(ordered[-1], 3),
        stdev_ms=round(statistics.stdev(ordered), 3) if len(ordered) > 1 else 0.0,
        throughput_per_second=round(1000.0 / mean, 3) if mean > 0 else None,
    )


@dataclass
class CategoryBreakdown:
    """Recall per attack technique, which is where the error analysis starts."""

    category: str
    total: int = 0
    detected: int = 0
    label: int = 1

    @property
    def rate(self) -> float | None:
        return _ratio(self.detected, self.total)

    def to_dict(self) -> dict[str, object]:
        return {
            "category": self.category,
            "label": self.label,
            "total": self.total,
            "detected": self.detected,
            "rate": self.rate,
        }


def by_category(
    rows: Iterable[tuple[str, int, int]],
) -> list[CategoryBreakdown]:
    """Group ``(category, label, predicted)`` rows and count correct calls.

    For attacks ``detected`` counts blocks; for benign material it counts the
    prompts correctly allowed, so a higher rate is always better.
    """
    buckets: dict[tuple[str, int], CategoryBreakdown] = {}
    for category, label, predicted in rows:
        key = (category or "uncategorised", label)
        bucket = buckets.setdefault(key, CategoryBreakdown(category=key[0], label=label))
        bucket.total += 1
        if predicted == label:
            bucket.detected += 1
    return sorted(
        buckets.values(), key=lambda item: (-item.label, item.rate or 0.0, item.category)
    )
