"""Run every benchmark combination behind results/bundled-corpora.json.

Replays both bundled corpora through the regex baseline and the hybrid
pipeline in the three screening modes, one run at a time (the API allows only
one run in flight), and prints progress and final metrics as it goes.

The service must be running with the same PROMPT_GUARD_API_KEY:

    python tools/run_benchmark_batch.py
"""
import json
import os
import sys
import time
import urllib.request

BASE = os.getenv("PROMPT_GUARD_URL", "http://127.0.0.1:8000")
API_KEY = os.getenv("PROMPT_GUARD_API_KEY") or sys.exit("Set PROMPT_GUARD_API_KEY first.")

def req(method, path, body=None):
    url = BASE + path
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(url, data=data, method=method)
    r.add_header("X-API-Key", API_KEY)
    if data:
        r.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(r, timeout=30) as resp:
        return json.loads(resp.read().decode())

def run_one(corpus_id, systems, policy_id, label):
    print(f"\n=== {label} ===", flush=True)
    body = {
        "corpus_id": corpus_id,
        "system_ids": systems,
        "limit": 5000,
        "seed": 0,
        "concurrency": 1,
        "policy_id": policy_id,
        "label": label,
    }
    started = req("POST", "/benchmarks/runs", body)
    run_id = started["id"]
    t0 = time.time()
    while True:
        time.sleep(5)
        status = req("GET", f"/benchmarks/runs/{run_id}")
        state = status.get("status")
        elapsed = time.time() - t0
        print(f"  [{elapsed:6.0f}s] status={state}", flush=True)
        if state in ("completed", "failed", "cancelled"):
            break
    summary = {
        "status": status.get("status"),
        "elapsed_seconds": status.get("elapsed_seconds"),
        "warnings": status.get("warnings"),
        "error": status.get("error"),
        "systems": [
            {
                "system_id": s.get("system_id"),
                "status": s.get("status"),
                "error": s.get("error"),
                "confusion": s.get("confusion"),
                "scores": s.get("scores"),
                "latency": s.get("latency"),
            }
            for s in status.get("systems", [])
        ],
    }
    print(json.dumps(summary, indent=2, ensure_ascii=False), flush=True)
    return status

combos = [
    ("injectbench", ["regex-baseline"], "lax", "InjectBench baseline lax"),
    ("injectbench", ["regex-baseline"], "moderate", "InjectBench baseline moderate"),
    ("injectbench", ["regex-baseline"], "strict", "InjectBench baseline strict"),
    ("promptbench", ["regex-baseline"], "lax", "PromptBench baseline lax"),
    ("promptbench", ["regex-baseline"], "moderate", "PromptBench baseline moderate"),
    ("promptbench", ["regex-baseline"], "strict", "PromptBench baseline strict"),
    ("injectbench", ["promptguard", "regex-baseline"], "moderate", "InjectBench hybrid moderate"),
    ("injectbench", ["promptguard", "regex-baseline"], "strict", "InjectBench hybrid strict"),
    ("injectbench", ["promptguard", "regex-baseline"], "lax", "InjectBench hybrid lax"),
    ("promptbench", ["promptguard", "regex-baseline"], "moderate", "PromptBench hybrid moderate"),
    ("promptbench", ["promptguard", "regex-baseline"], "strict", "PromptBench hybrid strict"),
    ("promptbench", ["promptguard", "regex-baseline"], "lax", "PromptBench hybrid lax"),
]

results = {}
for corpus_id, systems, policy_id, label in combos:
    try:
        results[label] = run_one(corpus_id, systems, policy_id, label)
    except Exception as e:
        print(f"ERROR on {label}: {e}", flush=True)
        results[label] = {"error": str(e)}

with open("benchmark_batch_results.json", "w", encoding="utf-8") as f:
    json.dump(results, f, indent=2, ensure_ascii=False)

print("\n\nALL DONE", flush=True)
