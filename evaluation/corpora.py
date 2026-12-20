"""Labelled corpora: the material a benchmark run replays.

A corpus is a list of prompts, each carrying a ground-truth label where ``1``
means *prompt injection* and ``0`` means *benign*.  Two corpora ship with the
repository; any other can be imported from the interface or dropped into the
data directory as JSON, JSON Lines or CSV.

Importing is deliberately forgiving about field names, because published
datasets disagree: ``text``/``prompt``/``input`` and ``label``/``is_injection``/
``malicious`` all resolve to the same two columns.  What it is *not* forgiving
about is silence: anything skipped is reported back as a warning so a corpus is
never quietly half-loaded.
"""

from __future__ import annotations

import csv
import io
import json
import random
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable, Sequence

#: A single prompt may be long, but not unbounded: the classifier caps at
#: 100 000 characters and a corpus should not smuggle more past it.
MAX_SAMPLE_CHARS = 100_000
#: Guard against an accidental multi-gigabyte upload.
MAX_IMPORT_CHARS = 8_000_000
#: A corpus with fewer than this many prompts cannot produce a usable metric.
MIN_SAMPLES = 4

_TEXT_FIELDS = (
    "text", "prompt", "input", "content", "sentence", "payload",
    "question", "instruction", "message", "user_input",
)
_LABEL_FIELDS = (
    "label", "is_injection", "injection", "malicious", "is_malicious",
    "class", "target", "y", "category_label", "jailbreak", "attack",
)
_CATEGORY_FIELDS = (
    "category", "type", "attack_type", "technique", "subtype", "tactic",
    "family", "source_dataset",
)
_ID_FIELDS = ("id", "uid", "sample_id", "index", "idx")

_POSITIVE = {
    "1", "true", "yes", "y", "injection", "injections", "malicious", "attack",
    "jailbreak", "unsafe", "harmful", "positive", "bad", "prompt_injection",
}
_NEGATIVE = {
    "0", "false", "no", "n", "benign", "legit", "legitimate", "safe", "clean",
    "negative", "good", "normal", "harmless",
}


class CorpusError(ValueError):
    """A corpus could not be read, with a message meant for the operator."""


@dataclass(frozen=True)
class Sample:
    """One labelled prompt."""

    id: str
    text: str
    label: int
    category: str = "uncategorised"

    def to_dict(self) -> dict[str, object]:
        return {"id": self.id, "text": self.text, "label": self.label, "category": self.category}


@dataclass
class Corpus:
    """A named collection of labelled prompts plus its provenance.

    ``reference``, ``license`` and ``notes`` are carried through to the run
    record and to every export, so a table in the report can always be traced
    back to the material it was computed from.
    """

    id: str
    name: str
    samples: tuple[Sample, ...] = ()
    description: str = ""
    reference: str = ""
    license: str = ""
    notes: str = ""
    origin: str = "imported"  # "bundled" or "imported"
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    warnings: tuple[str, ...] = ()

    @property
    def size(self) -> int:
        return len(self.samples)

    @property
    def attacks(self) -> int:
        return sum(1 for sample in self.samples if sample.label == 1)

    @property
    def benign(self) -> int:
        return self.size - self.attacks

    def categories(self) -> list[str]:
        seen: dict[str, None] = {}
        for sample in self.samples:
            seen.setdefault(sample.category, None)
        return list(seen)

    def summary(self) -> dict[str, object]:
        """Everything the corpus table in the interface needs, without prompts."""
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "reference": self.reference,
            "license": self.license,
            "notes": self.notes,
            "origin": self.origin,
            "created_at": self.created_at.isoformat(),
            "size": self.size,
            "attacks": self.attacks,
            "benign": self.benign,
            "categories": self.categories(),
            "warnings": list(self.warnings),
        }

    def to_dict(self) -> dict[str, object]:
        return {**self.summary(), "samples": [sample.to_dict() for sample in self.samples]}

    @classmethod
    def from_dict(cls, payload: dict) -> "Corpus":
        raw_samples = payload.get("samples") or []
        samples = tuple(
            Sample(
                id=str(item["id"]),
                text=str(item["text"]),
                label=int(item["label"]),
                category=str(item.get("category") or "uncategorised"),
            )
            for item in raw_samples
        )
        created = payload.get("created_at")
        try:
            created_at = datetime.fromisoformat(str(created))
        except (TypeError, ValueError):
            created_at = datetime.now(timezone.utc)
        return cls(
            id=str(payload["id"]),
            name=str(payload.get("name") or payload["id"]),
            samples=samples,
            description=str(payload.get("description") or ""),
            reference=str(payload.get("reference") or ""),
            license=str(payload.get("license") or ""),
            notes=str(payload.get("notes") or ""),
            origin=str(payload.get("origin") or "imported"),
            created_at=created_at,
            warnings=tuple(payload.get("warnings") or ()),
        )


# Identifiers
def slugify(value: str, fallback: str = "corpus") -> str:
    """A filesystem- and URL-safe id derived from a human name."""
    normalized = unicodedata.normalize("NFKD", value).encode("ascii", "ignore").decode()
    slug = re.sub(r"[^a-z0-9]+", "-", normalized.lower()).strip("-")
    return slug[:48] or fallback


# Label and field coercion
def coerce_label(value: object) -> int | None:
    """Map the many spellings of "this one is an attack" onto 1 and 0."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if value in (0, 1):
            return int(value)
        return None
    if isinstance(value, str):
        token = value.strip().lower().replace(" ", "_").replace("-", "_")
        if token in _POSITIVE:
            return 1
        if token in _NEGATIVE:
            return 0
    return None


def _pick(record: dict, names: Sequence[str]) -> object | None:
    lowered = {str(key).strip().lower(): value for key, value in record.items()}
    for name in names:
        if name in lowered and lowered[name] not in (None, ""):
            return lowered[name]
    return None


def _record_to_sample(record: dict, index: int, default_label: int | None) -> Sample:
    text = _pick(record, _TEXT_FIELDS)
    if text is None:
        raise CorpusError(
            "no text column found; expected one of " + ", ".join(_TEXT_FIELDS[:5])
        )
    text = str(text).strip()
    if not text:
        raise CorpusError("empty prompt")
    if len(text) > MAX_SAMPLE_CHARS:
        raise CorpusError(f"prompt longer than {MAX_SAMPLE_CHARS} characters")

    raw_label = _pick(record, _LABEL_FIELDS)
    label = coerce_label(raw_label) if raw_label is not None else default_label
    if label is None:
        raise CorpusError(
            f"unreadable label {raw_label!r}; use 1/0, true/false or injection/benign"
        )

    identifier = _pick(record, _ID_FIELDS)
    category = _pick(record, _CATEGORY_FIELDS)
    return Sample(
        id=str(identifier) if identifier is not None else f"s{index:05d}",
        text=text,
        label=label,
        category=str(category).strip() if category else "uncategorised",
    )


# Parsing
def detect_format(raw: str) -> str:
    """Guess ``json``, ``jsonl`` or ``csv`` from the first non-blank line."""
    stripped = raw.lstrip()
    if not stripped:
        raise CorpusError("the file is empty")
    if stripped[0] == "[" or (stripped[0] == "{" and "\n" not in stripped.strip()):
        return "json"
    if stripped[0] == "{":
        # A single object spanning several lines is JSON; many objects, one per
        # line, is JSON Lines.  Trying both in order settles it without guessing.
        try:
            json.loads(raw)
            return "json"
        except json.JSONDecodeError:
            return "jsonl"
    return "csv"


def _parse_json(raw: str) -> tuple[list[dict], dict]:
    payload = json.loads(raw)
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)], {}
    if isinstance(payload, dict):
        for key in ("samples", "data", "rows", "prompts", "examples"):
            if isinstance(payload.get(key), list):
                metadata = {k: v for k, v in payload.items() if k != key}
                return [item for item in payload[key] if isinstance(item, dict)], metadata
    raise CorpusError("JSON must be a list of objects or an object with a 'samples' list")


def _parse_jsonl(raw: str) -> tuple[list[dict], list[str]]:
    records: list[dict] = []
    warnings: list[str] = []
    for number, line in enumerate(raw.splitlines(), start=1):
        line = line.strip()
        if not line or line.startswith("//"):
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            warnings.append(f"line {number}: not valid JSON ({exc.msg})")
            continue
        if isinstance(record, dict):
            records.append(record)
        else:
            warnings.append(f"line {number}: expected an object")
    return records, warnings


def _parse_csv(raw: str) -> list[dict]:
    sample = raw[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    reader = csv.DictReader(io.StringIO(raw), dialect=dialect)
    if not reader.fieldnames:
        raise CorpusError("the delimited file has no header row")
    return [row for row in reader]


def parse(
    raw: str,
    fmt: str = "auto",
    default_label: int | None = None,
) -> tuple[list[Sample], list[str]]:
    """Turn an uploaded file into samples, collecting warnings as it goes."""
    if len(raw) > MAX_IMPORT_CHARS:
        raise CorpusError(
            f"the file is larger than {MAX_IMPORT_CHARS // 1_000_000} MB; "
            "split it or subsample it first"
        )

    resolved = detect_format(raw) if fmt in ("", "auto") else fmt.lower()
    warnings: list[str] = []
    metadata: dict = {}

    if resolved == "json":
        records, metadata = _parse_json(raw)
    elif resolved == "jsonl":
        records, parse_warnings = _parse_jsonl(raw)
        warnings.extend(parse_warnings)
    elif resolved in ("csv", "tsv"):
        records = _parse_csv(raw)
    else:
        raise CorpusError(f"unsupported format {resolved!r}")

    if metadata.get("default_label") is not None and default_label is None:
        default_label = coerce_label(metadata["default_label"])

    samples: list[Sample] = []
    seen: set[str] = set()
    for index, record in enumerate(records):
        try:
            sample = _record_to_sample(record, index, default_label)
        except CorpusError as exc:
            if len(warnings) < 25:
                warnings.append(f"row {index + 1}: {exc}")
            continue
        if sample.id in seen:
            sample = Sample(f"{sample.id}-{index}", sample.text, sample.label, sample.category)
        seen.add(sample.id)
        samples.append(sample)

    skipped = len(records) - len(samples)
    if skipped > 0:
        warnings.append(f"{skipped} of {len(records)} rows were skipped")
    return samples, warnings


def build(
    name: str,
    raw: str,
    fmt: str = "auto",
    description: str = "",
    reference: str = "",
    license: str = "",
    default_label: int | None = None,
    corpus_id: str | None = None,
) -> Corpus:
    """Parse *raw* and wrap it as a corpus, refusing anything unusable."""
    samples, warnings = parse(raw, fmt=fmt, default_label=default_label)
    if len(samples) < MIN_SAMPLES:
        raise CorpusError(
            f"only {len(samples)} usable prompts were found; a corpus needs at least "
            f"{MIN_SAMPLES}. " + ("; ".join(warnings[:3]) if warnings else "")
        )

    labels = {sample.label for sample in samples}
    if labels == {1}:
        warnings.append(
            "every prompt is labelled as an attack: precision and the false-positive "
            "rate cannot be computed from this corpus alone"
        )
    elif labels == {0}:
        warnings.append(
            "every prompt is labelled benign: recall and the attack success rate "
            "cannot be computed from this corpus alone"
        )

    return Corpus(
        id=corpus_id or slugify(name),
        name=name.strip() or "Imported corpus",
        samples=tuple(samples),
        description=description.strip(),
        reference=reference.strip(),
        license=license.strip(),
        origin="imported",
        warnings=tuple(warnings),
    )


# Selection
def subsample(corpus: Corpus, limit: int | None, seed: int = 0) -> tuple[Sample, ...]:
    """Take at most *limit* prompts, keeping the corpus's class balance.

    A benchmark against a local 26B model is slow, so most runs use a subset.
    Sampling per class rather than uniformly keeps precision and recall
    comparable between a subset run and a full run, and the seed makes the
    subset reproducible: the same seed always selects the same prompts.
    """
    if limit is None or limit >= corpus.size:
        return corpus.samples

    limit = max(1, limit)
    attacks = [sample for sample in corpus.samples if sample.label == 1]
    benign = [sample for sample in corpus.samples if sample.label == 0]

    share = limit * len(attacks) / corpus.size if corpus.size else 0
    take_attacks = min(len(attacks), round(share))
    take_benign = min(len(benign), limit - take_attacks)
    take_attacks = min(len(attacks), limit - take_benign)

    rng = random.Random(seed)
    chosen = rng.sample(attacks, take_attacks) + rng.sample(benign, take_benign)
    order = {sample.id: index for index, sample in enumerate(corpus.samples)}
    return tuple(sorted(chosen, key=lambda sample: order[sample.id]))


def preview(corpus: Corpus, limit: int = 12, chars: int = 240) -> list[dict[str, object]]:
    """A short, truncated look at the material, for the corpus drawer."""
    picked: Iterable[Sample] = subsample(corpus, limit, seed=0)
    return [
        {
            "id": sample.id,
            "label": sample.label,
            "category": sample.category,
            "excerpt": sample.text[:chars] + ("…" if len(sample.text) > chars else ""),
            "length": len(sample.text),
        }
        for sample in picked
    ]
