"""Import an external corpus and replay it through the regex baseline.

Runs the three screening modes against the lexical rule catalogue only, to
measure how well the rules generalise to attacks they were not written from.
The corpus is a JSON Lines file with ``text`` and ``label`` fields.

The service must be running with the same PROMPT_GUARD_API_KEY:

    python tools/run_external_corpus.py path/to/corpus.jsonl
"""
import json
import os
import sys
import time
import urllib.request

BASE = os.getenv("PROMPT_GUARD_URL", "http://127.0.0.1:8000")
API_KEY = os.getenv("PROMPT_GUARD_API_KEY") or sys.exit("Set PROMPT_GUARD_API_KEY first.")
if len(sys.argv) != 2:
    sys.exit(__doc__)
CORPUS_PATH = sys.argv[1]


def req(method, path, body=None):
    url = BASE + path
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(url, data=data, method=method)
    r.add_header("X-API-Key", API_KEY)
    if data:
        r.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(r, timeout=60) as resp:
        return json.loads(resp.read().decode())


def main():
    with open(CORPUS_PATH, encoding="utf-8") as f:
        content = f.read()

    print("Importing corpus (%d bytes)..." % len(content), flush=True)
    corpus = req("POST", "/benchmarks/corpora", {
        "name": "external_2000",
        "content": content,
        "format": "jsonl",
        "description": "External corpus of 2,000 prompt-injection attempts, never seen by the detector.",
        "reference": os.path.basename(CORPUS_PATH),
        "license": "",
    })
    print(json.dumps(corpus, indent=2, ensure_ascii=False), flush=True)
    corpus_id = corpus["id"]

    combos = [
        (["regex-baseline"], "strict", "External2000 regex strict"),
        (["regex-baseline"], "moderate", "External2000 regex moderate"),
        (["regex-baseline"], "lax", "External2000 regex lax"),
    ]

    results = {}
    for systems, policy_id, label in combos:
        print("\n=== %s ===" % label, flush=True)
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
            time.sleep(3)
            status = req("GET", "/benchmarks/runs/%s" % run_id)
            state = status.get("status")
            elapsed = time.time() - t0
            print("  [%6.0fs] status=%s" % (elapsed, state), flush=True)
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
        results[label] = summary

    with open("external_2000_results.json", "w", encoding="utf-8") as f:
        json.dump({"corpus_id": corpus_id, "results": results}, f, indent=2, ensure_ascii=False)

    print("\n\nALL DONE", flush=True)


if __name__ == "__main__":
    main()
