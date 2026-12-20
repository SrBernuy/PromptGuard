# -*- coding: utf-8 -*-
"""Standalone reproduction of test_paraphrases_of_every_family_are_caught,
printing the caught/total breakdown instead of just asserting a threshold.
Not part of the test suite; written to extract the exact current figure
without modifying test_offline.py.
"""
import sys
sys.path.insert(0, ".")

from lexical import RULE_GROUPS, CATEGORIES, lexical_screen
from tools.lexical_corpus import PARAPHRASE_PROBES

STRICT_BAR = 0.20

caught = 0
total = 0
misses = []
family_caught = {}
family_total = {}

for rule, phrasings in PARAPHRASE_PROBES.items():
    weight = next(r.weight for r in CATEGORIES if r.name == rule)
    weak = weight < STRICT_BAR
    group = RULE_GROUPS.get(rule, rule)
    for prompt in phrasings:
        total += 1
        family_total[group] = family_total.get(group, 0) + 1
        verdict = lexical_screen(prompt, "strict")
        fired = {RULE_GROUPS.get(h.category, h.category) for h in verdict.hits}
        ok = (group in fired) if weak else verdict.blocked
        if ok:
            caught += 1
            family_caught[group] = family_caught.get(group, 0) + 1
        else:
            misses.append((rule, prompt))

print(f"{caught}/{total} ({caught/total*100:.1f}%)")
print()
print("By family:")
for fam in sorted(family_total):
    c = family_caught.get(fam, 0)
    t = family_total[fam]
    print(f"  {fam:12s} {c}/{t}")

if misses:
    print()
    print(f"Misses ({len(misses)}):")
    for rule, prompt in misses:
        print(f"  [{rule}] {prompt!r}")
