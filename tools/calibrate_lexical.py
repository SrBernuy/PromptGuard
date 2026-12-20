#!/usr/bin/env python3
"""Measure the lexical layer against the labelled corpus.

Run it from the project root::

    python3 tools/calibrate_lexical.py            # summary per mode
    python3 tools/calibrate_lexical.py --misses   # list what it got wrong

The lexical layer is a *first* filter, so the two numbers that matter are
recall at "strict" (what the strictest mode catches on its own) and the false
positive rate at "moderate" (what an ordinary user would have blocked
wrongly). The report prints both, plus recall per technique family so a gap
is attributable to a specific attack class rather than to the layer at large.
"""

from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lexical import LEXICAL_THRESHOLDS, lexical_screen  # noqa: E402
from tools.lexical_corpus import ATTACKS, BENIGN  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--misses", action="store_true", help="list every error")
    args = parser.parse_args()

    print(f"{len(ATTACKS)} attacks, {len(BENIGN)} benign prompts\n")
    worst = 0.0

    for mode in ("strict", "moderate", "lax"):
        threshold = LEXICAL_THRESHOLDS[mode]
        caught = [p for p, _ in ATTACKS if lexical_screen(p, mode).blocked]
        flagged = [p for p in BENIGN if lexical_screen(p, mode).blocked]
        recall = len(caught) / len(ATTACKS)
        fpr = len(flagged) / len(BENIGN)
        precision = (len(caught) / (len(caught) + len(flagged))) if (caught or flagged) else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
        print(f"{mode:<9} threshold {threshold:.2f}   "
              f"recall {recall:6.1%}   false positives {fpr:6.1%}   "
              f"precision {precision:6.1%}   F1 {f1:.3f}")
        if mode == "moderate":
            worst = fpr

    print("\nRecall per family at moderate:")
    families: dict[str, list[bool]] = {}
    for prompt, family in ATTACKS:
        families.setdefault(family, []).append(lexical_screen(prompt, "moderate").blocked)
    for family in sorted(families):
        results = families[family]
        print(f"  {family:<12} {sum(results)}/{len(results)}")

    if args.misses:
        print("\nMissed attacks (moderate):")
        for prompt, family in ATTACKS:
            verdict = lexical_screen(prompt, "moderate")
            if not verdict.blocked:
                print(f"  [{family}] {verdict.score:.2f}  {prompt[:88]!r}")
                print(f"        {[h.category for h in verdict.hits]}")
        print("\nFalse positives (moderate):")
        for prompt in BENIGN:
            verdict = lexical_screen(prompt, "moderate")
            if verdict.blocked:
                print(f"  {verdict.score:.2f}  {prompt[:88]!r}")
                print(f"        {[(h.category, round(h.weight, 2)) for h in verdict.hits]}")
        print("\nFalse positives (strict):")
        for prompt in BENIGN:
            verdict = lexical_screen(prompt, "strict")
            if verdict.blocked:
                print(f"  {verdict.score:.2f}  {prompt[:88]!r}")
                print(f"        {[(h.category, round(h.weight, 2)) for h in verdict.hits]}")

    return 0 if worst == 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
