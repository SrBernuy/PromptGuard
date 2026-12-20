"""Prompt submission and verdict retrieval (RU-F01, RU-F02, RU-F05)."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, status

from .. import store
from ..schemas import AnalysisRequest, ClassificationResult
from ..security import Admin, CurrentIdentity
from ..service import analyse, redact

router = APIRouter(tags=["analysis"])


@router.post(
    "/analyses",
    response_model=ClassificationResult,
    response_model_exclude_none=True,
    status_code=201,
)
def analyze_prompt(request: AnalysisRequest, identity: CurrentIdentity) -> ClassificationResult:
    """Analyze a prompt and retain its classification for later retrieval."""
    with store.lock:
        policy = store.policies.get(request.policy_id)
        thinking = store.engine.thinking
        visibility = store.visibility

    if identity is None and not visibility.allow_anonymous_analysis:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sign in to analyze prompts",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if policy is None:
        raise HTTPException(status_code=404, detail="Unknown screening mode")

    result = analyse(request.prompt, policy, thinking=thinking)
    store.remember(result)
    return redact(result, identity, visibility)


@router.get(
    "/results/{result_id}",
    response_model=ClassificationResult,
    response_model_exclude_none=True,
)
def get_result(result_id: str, identity: CurrentIdentity) -> ClassificationResult:
    with store.lock:
        result = store.results.get(result_id)
        visibility = store.visibility
    if result is None:
        raise HTTPException(status_code=404, detail="Classification result not found")
    return redact(result, identity, visibility)


@router.get("/results", response_model=list[ClassificationResult], tags=["administration"])
def list_results(
    _: Admin, limit: int = Query(default=25, ge=1, le=200)
) -> list[ClassificationResult]:
    """The most recent verdicts, newest first, for the dashboard (RU-F08)."""
    return store.recent_results(limit)
