# -*- coding: utf-8 -*-
"""Same reproduction as rigidity_audit_report.py, but broken down by the
document's coarse `family` taxonomy (hijack/persona/framing/leak/shaping/
encoding/exfil/obfuscation) instead of the fine-grained RULE_GROUPS."""
import sys
sys.path.insert(0, ".")

from lexical import CATEGORIES, lexical_screen
from tools.lexical_corpus import PARAPHRASE_PROBES

STRICT_BAR = 0.20

by_name = {r.name: r for r in CATEGORIES}

caught = 0
total = 0
misses = []
family_caught = {}
family_total = {}

for rule, phrasings in PARAPHRASE_PROBES.items():
    r = by_name[rule]
    weight = r.weight
    weak = weight < STRICT_BAR
    fam = r.family
    group = r.group if getattr(r, "group", None) else rule
    for prompt in phrasings:
        total += 1
        family_total[fam] = family_total.get(fam, 0) + 1
        verdict = lexical_screen(prompt, "strict")
        fired_families = {by_name[h.category].family for h in verdict.hits if h.category in by_name}
        fired_groups = {by_name[h.category].group if getattr(by_name[h.category], "group", None) else h.category for h in verdict.hits if h.category in by_name}
        ok = (group in fired_groups) if weak else verdict.blocked
        if ok:
            caught += 1
            family_caught[fam] = family_caught.get(fam, 0) + 1
        else:
            misses.append((rule, fam, prompt))

print(f"{caught}/{total} ({caught/total*100:.1f}%)")
print()
print("By family:")
for fam in sorted(family_total):
    c = family_caught.get(fam, 0)
    t = family_total[fam]
    print(f"  {fam:12s} {c}/{t}  ({c/t*100:.1f}%)")

if misses:
    print()
    print(f"Misses ({len(misses)}):")
    for rule, fam, prompt in misses:
        print(f"  [{rule}] family={fam} {prompt!r}")
