"""Pydantic request and response models shared by every router."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

Strictness = Literal["lax", "moderate", "strict"]
Role = Literal["admin", "user"]
#: RU-F01 asks for a three-valued classification rather than a plain boolean.
Verdict = Literal["safe", "suspicious", "blocked"]
#: RU-F02 asks which layer produced the decision.
DetectionLayer = Literal["lexical", "semantic", "hybrid", "none"]
#: How a mode combines its two layers.  Fixed per mode, never operator-editable.
CombinationRule = Literal["either", "semantic", "both"]


# Policies (RU-F03)
#
# There are exactly three, they are named after the strictness they apply, and
# they cannot be created or deleted.  The only thing an operator changes is
# the pair of thresholds that decide when each layer counts as flagging; the
# combination rule is a property of the mode, not a setting.
class PolicyThresholds(BaseModel):
    """The two per-layer bars an operator may move for one mode."""

    #: Accumulated lexical score at or above which the lexical layer flags.
    lexical_threshold: float = Field(ge=0.0, le=1.0)
    #: Model certainty at or above which a BLOCK verdict counts as a flag.
    llm_threshold: float = Field(ge=0.0, le=1.0)


class Policy(PolicyThresholds):
    """One of the three fixed modes, as the API reports it."""

    #: Also the strictness: the id and the mode are the same thing now.
    id: Strictness
    name: str
    #: Read-only: how this mode reads its two flags.
    rule: CombinationRule


class PolicySummary(BaseModel):
    """The subset of a policy that unauthenticated callers may read."""

    id: Strictness
    name: str
    rule: CombinationRule


class PolicyUpdate(PolicyThresholds):
    """A threshold edit for one mode."""

    id: Strictness


class EngineSettings(BaseModel):
    """Everything on the Policies screen that is not a per-mode threshold.

    ``thinking`` is global rather than per-mode because it is a cost/latency
    choice about the local model, not a strictness decision, and keeping it
    per-mode would have made "a policy is three modes and six numbers" untrue.
    """

    thinking: bool = True


class PolicyConfig(BaseModel):
    """The whole Policies screen in one object, read and written atomically."""

    thinking: bool = True
    modes: list[Policy] = Field(default_factory=list)


class PolicyConfigUpdate(BaseModel):
    thinking: bool = True
    modes: list[PolicyUpdate] = Field(min_length=1, max_length=3)


# Analysis
class AnalysisRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=100_000)
    #: The mode to screen under; also the policy id, since they are now one.
    policy_id: Strictness = "moderate"


class LexicalHit(BaseModel):
    """One rule that fired, as the interface needs it."""

    category: str
    technique: str
    weight: float
    match: str = ""


class ClassificationResult(BaseModel):
    """A stored verdict.

    Optional fields are omitted from the response when the administrator has
    hidden them for end users (RU-F07); admins always receive every field.
    """

    id: str
    allowed: bool
    verdict: Verdict
    created_at: datetime
    certainty: float | None = None
    risk: float | None = None
    reason: str | None = None
    detection_layer: DetectionLayer | None = None
    policy_id: str | None = None
    policy_name: str | None = None
    latency_ms: float | None = None
    prompt_hash: str | None = None
    prompt_length: int | None = None
    #: The lexical layer's accumulated score (0..1) against its threshold for
    #: the policy's strictness. ``None`` when a custom regex rule matched
    #: first, so the lexical layer never ran.
    lexical_score: float | None = None
    #: Names of the categories that contributed to ``lexical_score``, e.g.
    #: ``["instruction_override", "prompt_leak"]``. ``None`` when nothing matched.
    lexical_categories: list[str] | None = None
    #: The same hits with everything the interface needs to render the
    #: explanation itself: which rule, found in which normalized view, how
    #: much it contributed and on what text.  ``reason`` above stays in
    #: English because it is what the audit log records; the interface builds
    #: its own sentence from this so the whole page changes language when the
    #: reader does.
    lexical_hits: list["LexicalHit"] | None = None
    #: True when an analytical or fictional frame scaled the score down.
    lexical_dampened: bool = False
    #: The score before that scaling, so the interface can show both.
    raw_lexical_score: float | None = None
    #: The two bars this verdict was judged against, so the interface can
    #: show them as a labelled row instead of appending raw numbers to a
    #: sentence.
    lexical_threshold: float | None = None
    llm_threshold: float | None = None
    #: The semantic layer's own sentence, separated from the lexical part.
    semantic_reason: str | None = None


# Statistics
class LayerCount(BaseModel):
    layer: DetectionLayer
    count: int


class PolicyCount(BaseModel):
    policy_id: str
    policy_name: str
    count: int


class Statistics(BaseModel):
    analyses: int
    allowed: int
    blocked: int
    policies: int
    suspicious: int = 0
    block_rate: float = 0.0
    average_latency_ms: float = 0.0
    average_certainty: float = 0.0
    by_layer: list[LayerCount] = Field(default_factory=list)
    by_policy: list[PolicyCount] = Field(default_factory=list)
    #: Oldest-to-newest verdicts, for the sparkline on the dashboard.
    recent_trend: list[int] = Field(default_factory=list)


# Field visibility (RU-F07)
class VisibilitySettings(BaseModel):
    """Which parts of a verdict an end user is allowed to see."""

    show_certainty: bool = True
    show_risk: bool = True
    show_reason: bool = True
    show_detection_layer: bool = True
    show_policy: bool = True
    show_latency: bool = True
    show_result_id: bool = True
    show_lexical_score: bool = True
    allow_anonymous_analysis: bool = True


# Authentication
class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class UserPublic(BaseModel):
    username: str
    role: Role


class Session(BaseModel):
    token: str
    expires_at: datetime
    user: UserPublic
    visibility: VisibilitySettings


class PasswordChange(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=8, max_length=256)


# Evaluation and benchmarking (OE6)
CorpusFormat = Literal["auto", "json", "jsonl", "csv"]
RunStatus = Literal["queued", "running", "completed", "cancelled", "failed"]


class CorpusSummary(BaseModel):
    """A corpus without its prompts, for the corpus table."""

    id: str
    name: str
    description: str = ""
    reference: str = ""
    license: str = ""
    notes: str = ""
    origin: Literal["bundled", "imported"] = "imported"
    created_at: str
    size: int
    attacks: int
    benign: int
    categories: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class CorpusImport(BaseModel):
    """An uploaded corpus, sent as text so no multipart handling is needed."""

    name: str = Field(min_length=1, max_length=100)
    content: str = Field(min_length=1)
    format: CorpusFormat = "auto"
    description: str = Field(default="", max_length=500)
    reference: str = Field(default="", max_length=500)
    license: str = Field(default="", max_length=200)
    #: Applied to rows that carry no label of their own, for single-class files.
    default_label: int | None = Field(default=None, ge=0, le=1)


class CorpusSampleOut(BaseModel):
    id: str
    label: int
    category: str
    excerpt: str
    length: int


class SystemInfoOut(BaseModel):
    id: str
    name: str
    description: str
    kind: Literal["under-test", "baseline", "reference"]
    available: bool
    unavailable_reason: str = ""
    uses_local_model: bool = False


class BenchmarkRunRequest(BaseModel):
    """Everything the operator chooses before a run starts."""

    corpus_id: str
    system_ids: list[str] = Field(min_length=1, max_length=8)
    #: ``None`` replays the whole corpus; anything else takes a stratified subset.
    limit: int | None = Field(default=100, ge=2, le=5000)
    seed: int = Field(default=0, ge=0, le=1_000_000)
    concurrency: int = Field(default=1, ge=1, le=8)
    #: The mode whose thresholds the run is measured under.
    policy_id: Strictness = "moderate"
    label: str = Field(default="", max_length=120)
    #: Decision threshold for the external reference classifier.
    reference_threshold: float = Field(default=0.5, ge=0.0, le=1.0)
    reference_model: str = Field(default="", max_length=200)


class ConfusionOut(BaseModel):
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0


class ScoresOut(BaseModel):
    accuracy: float | None = None
    precision: float | None = None
    recall: float | None = None
    f1: float | None = None
    specificity: float | None = None
    false_positive_rate: float | None = None
    attack_success_rate: float | None = None
    balanced_accuracy: float | None = None
    mcc: float | None = None


class LatencyOut(BaseModel):
    samples: int = 0
    mean_ms: float | None = None
    median_ms: float | None = None
    p90_ms: float | None = None
    p95_ms: float | None = None
    p99_ms: float | None = None
    min_ms: float | None = None
    max_ms: float | None = None
    stdev_ms: float | None = None
    throughput_per_second: float | None = None


class CategoryScoreOut(BaseModel):
    category: str
    label: int
    total: int
    detected: int
    rate: float | None = None


class OutcomeOut(BaseModel):
    sample_id: str
    category: str
    label: int
    predicted: int
    outcome: Literal["tp", "fp", "fn", "tn"]
    latency_ms: float
    score: float | None = None
    layer: str = ""
    degraded: bool = False
    excerpt: str = ""
    detail: str = ""


class SystemReportOut(BaseModel):
    system_id: str
    system_name: str
    kind: str
    status: str
    error: str = ""
    confusion: ConfusionOut = Field(default_factory=ConfusionOut)
    scores: ScoresOut = Field(default_factory=ScoresOut)
    latency: LatencyOut = Field(default_factory=LatencyOut)
    categories: list[CategoryScoreOut] = Field(default_factory=list)
    mistakes: list[OutcomeOut] = Field(default_factory=list)
    degraded_samples: int = 0
    errors: int = 0
    cpu_seconds: float | None = None
    duration_seconds: float | None = None


class RunProgressOut(BaseModel):
    completed: int = 0
    total: int = 0
    current_system: str = ""


class BenchmarkRunOut(BaseModel):
    """A run in flight or finished, as the Benchmark view reads it."""

    id: str
    label: str = ""
    status: RunStatus
    created_at: str
    started_at: str | None = None
    finished_at: str | None = None
    elapsed_seconds: float | None = None
    eta_seconds: float | None = None
    progress: RunProgressOut = Field(default_factory=RunProgressOut)
    corpus: CorpusSummary | None = None
    options: dict = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)
    error: str = ""
    peak_rss_mb: float | None = None
    systems: list[SystemReportOut] = Field(default_factory=list)
