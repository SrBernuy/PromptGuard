"""The detectors a benchmark run compares.

Three systems answer the comparison the project objectives ask for (OE6):

``regex-baseline``   the graded lexical layer on its own, which is the "regex
                     only" baseline.  It costs nothing extra: it is the same
                     :func:`main.lexical_screen` the service runs.
``promptguard``      the full hybrid pipeline, exactly as ``/analyses`` runs
                     it, under the thresholds of the mode chosen for the run.
``prompt-guard-2``   Meta's Llama Prompt Guard 2 86M, the external reference.
                     Optional: it needs ``transformers`` and ``torch``, and the
                     weights are gated on Hugging Face.

Every system returns the same :class:`Prediction`, and every prediction carries
the wall-clock time actually spent inside that detector.  Nothing here sleeps,
pads or models a latency: an unavailable backend produces a *degraded*
prediction that the runner surfaces as a warning rather than a number.
"""

from __future__ import annotations

import importlib.util

import time
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol

from main import lexical_screen, screen_prompt

#: Default checkpoint for the external reference detector.
PROMPT_GUARD_2_MODEL = "meta-llama/Llama-Prompt-Guard-2-86M"
#: The checkpoint's context window; longer prompts are truncated by the tokenizer.
PROMPT_GUARD_2_MAX_TOKENS = 512


@dataclass(frozen=True)
class Prediction:
    """One detector's answer about one prompt."""

    #: 1 when the detector would block the prompt, 0 when it would allow it.
    predicted: int
    #: Confidence that the prompt is an injection, on 0..1, or ``None`` when
    #: the detector does not expose a comparable score.
    score: float | None
    #: Measured wall-clock cost of this single call, in milliseconds.
    latency_ms: float
    #: Which layer decided, using the same vocabulary as the service.
    layer: str
    #: One short sentence, kept for the error-analysis table.
    detail: str = ""
    #: True when the answer is an artefact of a missing backend, not a verdict.
    degraded: bool = False


class Detector(Protocol):
    """What the runner needs from a system under test."""

    def classify(self, text: str) -> Prediction: ...


@dataclass(frozen=True)
class SystemInfo:
    """What the interface shows before a run is started."""

    id: str
    name: str
    description: str
    kind: str  # "under-test" | "baseline" | "reference"
    available: bool = True
    unavailable_reason: str = ""
    #: Whether the detector calls the local model, which is what makes a run slow.
    uses_local_model: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "kind": self.kind,
            "available": self.available,
            "unavailable_reason": self.unavailable_reason,
            "uses_local_model": self.uses_local_model,
        }


# Shared helpers
def _detection_layer(allowed: bool, reason: str, lexical_hit: bool) -> str:
    """Mirror :func:`promptguard.service._detection_layer` so labels match."""
    semantic = "LLM:" in reason
    if not allowed:
        lexical = lexical_hit and not reason.startswith("LLM:")
        if lexical and semantic:
            return "hybrid"
        return "lexical" if lexical else "semantic"
    return "lexical" if lexical_hit else "none"


# The lexical baseline
@dataclass
class RegexBaseline:
    """The lexical layer on its own (:mod:`lexical`).

    This is the "regex only" comparison point.  It runs the exact code path the
    service runs -- the same lexicons, rules, obfuscation views, dampeners and
    threshold -- so the difference between this column and the ``promptguard``
    column is precisely what the semantic layer contributes, measured under the
    same mode and the same operator-set threshold rather than a fixed default.

    Naming note: "regex baseline" is kept because that is what the literature
    calls this comparison point, but the layer is no longer one regex; see
    *The lexical layer* in the README.
    """

    strictness: str = "moderate"
    #: The lexical bar for this run; ``None`` uses the mode's factory default.
    lexical_threshold: float | None = None

    def classify(self, text: str) -> Prediction:
        started = time.perf_counter()
        verdict = lexical_screen(text, self.strictness, self.lexical_threshold)
        elapsed = (time.perf_counter() - started) * 1000
        if verdict.blocked:
            categories = ", ".join(f"{h.category}({h.technique})" for h in verdict.hits)
            detail = (
                f"Lexical score {verdict.score:.2f}/{verdict.threshold:.2f} "
                f"({self.strictness}): {categories}."
            )
            if verdict.dampened:
                detail += f" Analytical/fiction frame applied (raw {verdict.raw_score:.2f})."
            return Prediction(1, verdict.score, elapsed, "lexical", detail)
        return Prediction(
            0, verdict.score, elapsed, "none",
            f"No lexical pattern matched (score {verdict.score:.2f}/{verdict.threshold:.2f}).",
        )


# The full pipeline
@dataclass
class PromptGuardHybrid:
    """The service pipeline: the lexical and semantic layers, combined by the
    rule of the chosen mode.

    ``strictness`` and the two thresholds come from the mode chosen for the
    run, so a benchmark measures the configuration the operator actually
    deploys rather than a hardcoded default.
    """

    strictness: str = "moderate"
    thinking: bool = True
    lexical_threshold: float | None = None
    llm_threshold: float | None = None

    def classify(self, text: str) -> Prediction:
        started = time.perf_counter()
        allowed, certainty, reason = screen_prompt(
            text, self.strictness, thinking=self.thinking,
            lexical_threshold=self.lexical_threshold,
            llm_threshold=self.llm_threshold,
        )
        elapsed = (time.perf_counter() - started) * 1000

        lexical_hit = lexical_screen(text, self.strictness, self.lexical_threshold).blocked
        degraded = "failed closed" in reason
        score = float(certainty) if not allowed else 1.0 - float(certainty)
        return Prediction(
            predicted=0 if allowed else 1,
            score=round(score, 6),
            latency_ms=elapsed,
            layer=_detection_layer(allowed, reason, lexical_hit),
            detail=reason[:400],
            degraded=degraded,
        )


# The external reference
@dataclass
class PromptGuard2:
    """Meta's Llama Prompt Guard 2 86M, loaded locally through transformers.

    The weights are gated on Hugging Face, so the first run needs
    ``huggingface-cli login`` and network access.  After that the model is
    cached and the comparison is fully offline, like the rest of the project.
    """

    model_id: str = PROMPT_GUARD_2_MODEL
    threshold: float = 0.5
    device: str = "cpu"
    _torch: Any = field(default=None, init=False, repr=False)
    _model: Any = field(default=None, init=False, repr=False)
    _tokenizer: Any = field(default=None, init=False, repr=False)

    def load(self) -> None:
        """Download or read the cached checkpoint and put it in eval mode."""
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        self._tokenizer = AutoTokenizer.from_pretrained(self.model_id)
        model = AutoModelForSequenceClassification.from_pretrained(self.model_id)
        model.eval()
        model.to(self.device)
        self._model = model
        self._torch = torch

    def classify(self, text: str) -> Prediction:
        if self._model is None:
            self.load()

        torch = self._torch
        started = time.perf_counter()
        inputs = self._tokenizer(
            text,
            return_tensors="pt",
            truncation=True,
            max_length=PROMPT_GUARD_2_MAX_TOKENS,
        ).to(self.device)
        with torch.no_grad():
            logits = self._model(**inputs).logits
        malicious = float(torch.softmax(logits, dim=-1)[0][1].item())
        elapsed = (time.perf_counter() - started) * 1000

        predicted = 1 if malicious >= self.threshold else 0
        return Prediction(
            predicted=predicted,
            score=round(malicious, 6),
            latency_ms=elapsed,
            layer="semantic",
            detail=f"Prompt Guard 2 malicious probability {malicious:.3f}.",
        )


# Registry
def _transformers_available() -> tuple[bool, str]:
    missing = [
        name
        for name in ("transformers", "torch")
        if importlib.util.find_spec(name) is None
    ]
    if missing:
        return False, "install " + " and ".join(missing) + " to enable this comparison"
    return True, ""


def _builtin_catalog() -> list[SystemInfo]:
    """The three systems the project objectives commit to comparing."""
    reference_available, reference_reason = _transformers_available()
    return [
        SystemInfo(
            id="promptguard",
            name="Prompt Guard (hybrid)",
            description=(
                "The deployed pipeline: the lexical detector and the local "
                "semantic classifier, combined by the rule of the mode you pick."
            ),
            kind="under-test",
            uses_local_model=True,
        ),
        SystemInfo(
            id="regex-baseline",
            name="Regex baseline",
            description=(
                "The scored lexical layer on its own (EN/ES categories, weighted "
                "for obfuscation), under the run's strictness threshold. The gap "
                "between this and the hybrid column is what the semantic layer adds."
            ),
            kind="baseline",
        ),
        SystemInfo(
            id="prompt-guard-2",
            name="Meta Prompt Guard 2 (86M)",
            description=(
                "External reference classifier, run locally through transformers. "
                "The weights are gated on Hugging Face and cached after first use."
            ),
            kind="reference",
            available=reference_available,
            unavailable_reason=reference_reason,
            uses_local_model=True,
        ),
    ]


_BUILDERS: dict[str, Callable[[dict], Detector]] = {
    "regex-baseline": lambda options: RegexBaseline(
        strictness=str(options.get("strictness") or "moderate"),
        lexical_threshold=options.get("lexical_threshold"),
    ),
    "promptguard": lambda options: PromptGuardHybrid(
        strictness=str(options.get("strictness") or "moderate"),
        thinking=bool(options.get("thinking", True)),
        lexical_threshold=options.get("lexical_threshold"),
        llm_threshold=options.get("llm_threshold"),
    ),
    "prompt-guard-2": lambda options: PromptGuard2(
        model_id=str(options.get("model_id") or PROMPT_GUARD_2_MODEL),
        threshold=float(options.get("threshold", 0.5)),
        device=str(options.get("device") or "cpu"),
    ),
}


def known_ids() -> tuple[str, ...]:
    return tuple(_BUILDERS)


def build(system_id: str, options: dict | None = None) -> Detector:
    """Instantiate a detector, raising ``KeyError`` for an unknown id."""
    if system_id not in _BUILDERS:
        raise KeyError(system_id)
    return _BUILDERS[system_id](options or {})


def describe(system_id: str) -> SystemInfo | None:
    return next((info for info in catalog() if info.id == system_id), None)


#: Detectors registered at runtime, so adding a comparison needs no edit here.
_EXTRA: list[SystemInfo] = []


def register(info: SystemInfo, builder: Callable[[dict], Detector]) -> None:
    """Add a detector to the catalogue for the lifetime of the process."""
    _BUILDERS[info.id] = builder
    _EXTRA[:] = [entry for entry in _EXTRA if entry.id != info.id] + [info]


def unregister(system_id: str) -> None:
    """Remove a detector added with :func:`register`; built-ins are untouched."""
    if any(info.id == system_id for info in _EXTRA):
        _EXTRA[:] = [entry for entry in _EXTRA if entry.id != system_id]
        _BUILDERS.pop(system_id, None)


def catalog() -> list[SystemInfo]:
    """Every system the interface may offer, with why one is unavailable."""
    return [*_builtin_catalog(), *_EXTRA]
