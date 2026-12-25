"""Post-reveal cross-check of the bulk-builder choices and competing iterator owners."""
from bisect import bisect_right
from collections import defaultdict
from struct import unpack_from
import re

from inputs import check, sha
from predict import BULK


def survey(s, plan):
    bulk = plan["evidence"]["bulk"]
    iterators = [int(x, 16) for x in bulk["alternatives"]]
    outlined, inlined = [int(bulk[k], 16) for k in ("outlined", "inlined")]
    targets = set(iterators + [BULK, outlined, inlined])
    base, data = s.section(".text")
    starts = sorted(s.t.fdes)
    sites = defaultdict(list)
    for m in re.finditer(b"[\xe8\xe9]", data):
        pos = m.start()
        if pos+5 > len(data):
            break
        pc = base+pos
        q = pc+5+unpack_from("<i", data, pos+1)[0]
        if q not in targets:
            continue
        i = bisect_right(starts, pc)-1
        if i < 0:
            continue
        a = starts[i]
        if pc+5 <= s.t.fdes[a]["end"]:
            k = pc-a+1
            check(s.dest(a, k) == q and s.refs(a)[k]["address"] == hex(pc), "bulk call decoding")
            sites[q].append((a, k))
    slots = [(a, v) for a, v in s.rel.items() if v in targets]
    check(not slots and not sites[outlined] and sites[inlined] == [(int(bulk["sibling"], 16), 135)],
          "bulk transfer outside references")
    check(all(sites[a] for a in iterators), "no dead iterator inference")
    callers = [a for a, k in sites[BULK]]
    check(len(callers) == 4 and callers == s.cohort(callers[0]) and
          all(k == 134 and s.n(x) == 274 for x, k in sites[BULK]) and
          len({s.dest(x, 67) for x in callers}) == 4 and
          len({s.dest(x, 222) for x in callers}) == 1, "bulk builder callers")
    selected = s.choices[BULK][195][0]
    next_best = sorted(iterators, key=lambda x: abs(x-BULK))[1]
    check(len(sites[selected]) == len(sites[next_best]) == 1, "both near iterators live")
    a, b = (sites[x][0][0] for x in [selected, next_best])
    check(s.dest(a, 682, "rip") in s.sites(b"--running-from-script") and
          s.dest(b, 2182, "rip") in s.sites(b"assertion failed: !arg.ends_with('/')"),
          "two disjoint contexts")
    return dict(selected=hex(selected), other_nearby=hex(next_best), relative_slots=slots,
                outside={hex(q): [dict(start=hex(x), length=s.n(x), code_sha256=sha(s.body(x)),
                                       field=k, instruction=s.refs(x)[k]) for x, k in sites[q]]
                         for q in sorted(targets)})
