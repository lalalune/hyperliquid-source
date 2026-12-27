"""Exercise real #115 plan construction through all three action handlers."""
from collections import Counter

from build import PRIOR, check, sha
import oracle as o

START = 0x3ddbe40
LENGTH = 1854


def extras():
    ids = tuple(range(11, 76))
    for name, default, duplicate in [
        ("rightmost", 90, None), ("middle", 22, None), ("leaf", 38, None),
        ("first_duplicate", 257, 12), ("last_duplicate", 257, 75),
        ("wide_transpose", 257, None),
    ]:
        yield o.Case(name, caller=default, default=default,
                     allowed=tuple(sorted(set(ids+(default,)))),
                     owners=tuple((i, default) for i in ids if i != default),
                     rows=tuple((i, (11 if i == duplicate else i,)) for i in ids))


def exercise(image, memory):
    original = (PRIOR/"vectors.tsv").read_text()
    by_label = {(c.name, v, r): c for c in o.cases() for v, r in o.layouts(c)}
    lines = [original.splitlines()[0]]
    trials = []
    for row in original.splitlines()[1:]:
        v = row.split("\t")
        if v[17] != "-":
            trials.append((by_label[tuple(v[:3])], v[1], v[2], row))
    check(len(trials) == 156, "prior plan input count")
    trials.extend((c, "tree", "tree", None) for c in extras())
    machine = o.Machine(memory)
    results = {}
    stats = {k: Counter() for k in o.ROUTES}
    for case, vault, request, expected in trials:
        for route in o.ROUTES:
            result = o.run(machine, case, route, vault, request)
            check(result == results.setdefault(case.name, result), "route or layout disagreement")
            check(result[-1] != "-" and result[0].split(":")[0] in {"ok", "62", "25", "26"},
                  "plan case")
            check((result[0] in {"ok", "62"}) == (result[1] != "-"), "plan success")
            row = o.vector(case, vault, request, result)
            if expected:
                check(row == expected, "pinned #115 case drift")
            stats[route].update(runs=1, steps=machine.steps, allocations=machine.allocations,
                                compares=machine.compares, trades=int(result[1] != "-"))
        lines.append(row)
    check(machine.visited[START] == 486, "actual plan calls")
    print("486 static #115 plan calls from 162 inputs through 3 handlers")
    # Preserve the expected error and its initialized payload at both
    # default branches and in the duplicate-asset path, including cleanup.
    controls = []
    changed = o.Machine(memory)
    names = {c.name: c for c, _, _, _ in trials}
    for route, name, off, old, new, want in [
        ("central", "explicit_default", 0x599, 0x26, 0x24, "24"),
        ("recording", "leaf", 0x1de, 0x26, 0x24, "24"),
        ("timed", "last_duplicate", 0x501, 0x25, 0x26, "26"),
    ]:
        check(image.body(START+off, 1) == bytes([old]), "interpreter change")
        changed.patches = {START+off: new}
        changed.cache.clear()
        out = o.run(changed, names[name], route, "tree", "tree")
        check(out[0] == want != results[name][0] and out[1] == "-", "unexpected target mutant")
        controls.append(dict(route=route, case=name, offset=off, original=old, changed=new,
                             baseline=results[name][0], result=want))
    hit = {x-START for xs in machine.by_route.values() for x in xs if START <= x < START+LENGTH}
    details = dict(prior_vectors_sha256=sha(original.encode()), runs=stats, target_changes=controls,
                   calls=machine.visited[START], cases=len(results),
                   outcomes=Counter(line.split("\t")[12] for line in lines[1:]),
                   executed_helpers={hex(k): v for k, v in machine.visited.items()})
    return "\n".join(lines)+"\n", hit, details
