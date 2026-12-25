#!/usr/bin/env python3
"""Every store to +0x10 (cumLedger) and +0x18 of a user row in node #115. Static: the pinned ELF is only read.

    python3 -B census.py created            stores to a row that an inserter returned (seconds)
    python3 -B census.py stored PART PARTS  stores to a row found in the map (about ten minutes with 8 parts)

`follow.py` of RE-010-i11358-locus-ust-removal gives the abstract interpreter and the address sites of the map.
"""
import collections
import pathlib
import re
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.setrecursionlimit(20000)
sys.path.insert(0, str(HERE.parents[2] / "tools"))
sys.path.insert(0, str(HERE.parent / "RE-010-i11358-locus-ust-removal"))
import follow as F  # noqa: E402

INSERTERS = (0x26F6BD0, 0x582C250)      # direct layout; `or_default` of the other two, over 0x4ef54c0
STORE = re.compile(r"^mov qword ptr \[(\w+) \+ 0x(10|18)\], ")


def call_index():
    """Target -> addresses of the five and six byte calls and jumps that may name it."""
    out = collections.defaultdict(list)
    for m in re.finditer(b"[\xe8\xe9]", F.TB):
        if m.start() + 5 <= len(F.TB):
            target = F.TVA + m.start() + 5 + struct.unpack_from("<i", F.TB, m.start() + 1)[0]
            if target in F.ENDS:
                out[target].append(F.TVA + m.start())
    for m in re.finditer(b"\xff[\x15\x25]", F.TB):
        if m.start() + 6 <= len(F.TB):
            slot = F.TVA + m.start() + 6 + struct.unpack_from("<i", F.TB, m.start() + 2)[0]
            if slot in F.REL:
                out[F.REL[slot]].append(F.TVA + m.start())
    return out


def callers(index, target):
    """(function, call) for each candidate that starts a decoded instruction."""
    out = set()
    for at in index[target]:
        try:
            start, end = F.func(at)
        except Exception:
            continue
        if start <= at < end and at in F.code(start, end):
            out.add((start, at))
    return sorted(out)


def created(index):
    """Follow RAX from each return of an inserter. Yields (function, call, {offset: {store: text}})."""
    F.BUDGET = 400_000
    for function, call in sorted(c for t in INSERTERS for c in callers(index, t)):
        size = F.code(function, F.ENDS[function])[call].size
        trace = F.Trace()
        trace.edges, trace.n = set(), 0
        state = F.St({"rsp": frozenset([("S", 0)]), "rax": frozenset([("U", 0)])})
        trace.run(function, state, start=call + size)
        stores = collections.defaultdict(dict)
        for event in trace.events:
            if event[0] == "write":
                stores[event[4]][event[2]] = event[3]
        yield function, call, stores


def stored(part, parts):
    """Follow each address of the map. Yields (site, complete, {(function, store, text)})."""
    F.BUDGET = 2_500_000
    for n, site in enumerate(F.sites()[0]):
        if n % parts == part:
            register = site[3].reg_name(site[3].operands[0].reg)
            events, _ = F.run(site[0], site[1] + site[3].size, register, site[2])
            hits = {(e[1], e[2], e[3]) for e in events
                    if e[0] == "dwrite" and e[4] == "via map+8" and STORE.match(e[3])}
            yield site[1], not any(e[0] == "budget" for e in events), hits


if __name__ == "__main__":
    if sys.argv[1] == "created":
        for function, call, stores in created(call_index()):
            print("%#x\t%#x\t%s" % (function, call, " ".join(
                "%s:%#x" % (offset, at) for offset, ats in sorted(stores.items(), key=str) for at in sorted(ats)) or "-"))
    else:
        for site, complete, hits in stored(int(sys.argv[2]), int(sys.argv[3])):
            print("%#x\t%s\t%s" % (site, "complete" if complete else "budget", " ".join(
                "%#x:%#x" % hit[:2] for hit in sorted(hits)) or "-"), flush=True)
