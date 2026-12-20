"""Aggregated counters behind the dashboard (RU-F08)."""

from __future__ import annotations

from collections import Counter

from fastapi import APIRouter

from .. import store
from ..schemas import LayerCount, PolicyCount, Statistics

router = APIRouter(tags=["service"])

#: How many recent verdicts feed the dashboard sparkline.
TREND_WINDOW = 40


@router.get("/stats", response_model=Statistics)
def get_statistics() -> Statistics:
    with store.lock:
        results = tuple(store.results.values())
        policy_names = {policy.id: policy.name for policy in store.policies.values()}
        policy_total = len(store.policies)

    analyses = len(results)
    allowed = sum(1 for result in results if result.allowed)
    blocked = analyses - allowed
    suspicious = sum(1 for result in results if result.verdict == "suspicious")
    latencies = [result.latency_ms for result in results if result.latency_ms is not None]
    certainties = [result.certainty for result in results if result.certainty is not None]

    layers = Counter(result.detection_layer or "none" for result in results)
    policies = Counter(result.policy_id or "unknown" for result in results)
    ordered = sorted(results, key=lambda item: item.created_at)[-TREND_WINDOW:]

    return Statistics(
        analyses=analyses,
        allowed=allowed,
        blocked=blocked,
        suspicious=suspicious,
        policies=policy_total,
        block_rate=round(blocked / analyses, 4) if analyses else 0.0,
        average_latency_ms=round(sum(latencies) / len(latencies), 1) if latencies else 0.0,
        average_certainty=round(sum(certainties) / len(certainties), 4) if certainties else 0.0,
        by_layer=[LayerCount(layer=layer, count=count) for layer, count in layers.most_common()],
        by_policy=[
            PolicyCount(
                policy_id=policy_id,
                policy_name=policy_names.get(policy_id, "(deleted policy)"),
                count=count,
            )
            for policy_id, count in policies.most_common()
        ],
        recent_trend=[0 if result.allowed else 1 for result in ordered],
    )
