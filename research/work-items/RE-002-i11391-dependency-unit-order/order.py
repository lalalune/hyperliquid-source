#!/usr/bin/env python3
"""Compare the function order of dependency crates in node #115 with builds at known units.

    python3 order.py ROOT=UNITS ...      # add build.sh roots to builds.json
    python3 order.py [--write]           # results from builds.json and the pinned binary
    python3 order.py --variants NAME=ROOT ...   # pairs and misplaced pairs of other 16-unit builds

A dependency is partitioned from its own source, so a build with the same release puts the
same functions into the same numbered codegen units. rustc sorts a unit by symbol name and
the linker keeps object order, so (unit, symbol path) is the predicted order. Functions are
paired by code: the masked body must occur once in the #115 window and once in the crate of
the build. `misplaced` is the number of pairs outside the longest correctly ordered chain.

MIN_PAIRS, MAX_SHARE and the verdict rule were fixed before this script was first run. They
are not blind for chrono: an earlier exploration had shown that 16 units fit it best. `url`
was added before any of its distances were computed.

The numbers of the units follow their sizes, so one changed item can renumber them all.
`any_unit_order` is the count for the best order of the units that a local search finds (an
upper limit of the minimum, builds up to ANY_MAX units). It favours high unit counts, so it
is shown but does not decide.

`own_misplaced` is the control: the same count for the functions of the build itself, whose
units are known, in the address order of the build. The first run counted names that several
objects define (local copies of drop glue) and gave 30 of 435 for tokio at 16 units; since
then such names are skipped. That fix was chosen from this control, not from #115."""
import bisect
import collections
import csv
import glob
import json
import math
import os
import random
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-002-i11391-object-order"))
import objects as O  # noqa: E402

MIN_PAIRS, MAX_SHARE, MIN_BYTES, ANY_MAX = 20, 0.15, 32, 20
# First and last function start of the densest run of registry names of the crate (gaps to
# 32 KiB joined). The names only choose the window; they are not used for the pairing.
WINDOWS = {
    "tokio": (0x5CDB100, 0x5CFE520), "chrono": (0x161DE30, 0x162C230), "serde_json": (0x5C4F710, 0x5C5D5A0),
    "url": (0x5D01F00, 0x5D0C970), "http": (0x2E4E6F0, 0x2E6AF40), "bytes": (0x161B860, 0x161DCE0),
    "rust_decimal": (0x5C422C0, 0x5C47020), "rayon_core": (0x5BBBB60, 0x5BC0F60)}


def path(sym):
    """Legacy symbol without its hash. Hashes depend on the build and only break ties."""
    m = re.search(r"17h[0-9a-f]{16}E", sym)
    return sym[:m.start()] if m else sym


def nm(p):
    for line in subprocess.run(["nm", "--defined-only", p], check=True, capture_output=True, text=True).stdout.splitlines():
        a, t, s = line.split(maxsplit=2)
        if t in "tTwW":
            yield int(a, 16), s


def digests(b, fns):
    s = O.C.sections(b)
    _, ta, to, _ = s[".text"]
    return {a: O.body(b[a - ta + to:a - ta + to + z], a) for a, z in fns}


def node(b):
    fns = [(a, z) for a, z in O.functions(b) if z >= MIN_BYTES]
    return {c: digests(b, [f for f in fns if lo <= f[0] <= hi]) for c, (lo, hi) in WINDOWS.items()}


def read_build(root):
    """{crate: {body: [unit, path]}} for bodies that occur once in the crate of the build,
    and {crate: [functions, misplaced]} of the build in its own address order."""
    exe = Path(root, "release/dep_units")
    b, at, out = exe.read_bytes(), collections.defaultdict(list), {}
    own_order = {}
    seen = collections.Counter(s for _, s in nm(str(exe)))
    for a, s in nm(str(exe)):
        if seen[s] == 1:  # a name that several objects define does not tell the unit
            at[a].append(s)
    fns = [(a, z) for a, z in O.functions(b) if a in at and z >= MIN_BYTES]
    for c in WINDOWS:
        own = {}
        for p in glob.glob(os.path.join(root, f"release/deps/dep_units-*.{c}.*-cgu.*.rcgu.o")):
            u = int(re.search(rf"\.{c}\.[0-9a-f]+-cgu\.(\d+)\.", p)[1])
            own.update((s, u) for _, s in nm(p))
        by = collections.defaultdict(list)
        mine = [(a, z) for a, z in fns if any(s in own for s in at[a])]
        for a, h in digests(b, mine).items():
            s = next(s for s in at[a] if s in own)
            by[h].append([own[s], path(s)])
        q = [min((own[s], path(s)) for s in at[a] if s in own) for a, _ in mine]
        own_order[c] = [len(q), misplaced(q)]
        out[c] = {h: v[0] for h, v in by.items() if len(v) == 1}
    return out, own_order


def misplaced(seq):
    t = []
    for x in seq:
        i = bisect.bisect_right(t, x)
        t[i:i + 1] = [x]
    return len(seq) - len(t)


def any_order(seq):
    """Fewest misplaced pairs when the units may stand in any order (local search)."""
    pos = collections.defaultdict(list)
    for i, (u, _) in enumerate(seq):
        pos[u].append(i)
    r, top = random.Random(1), None

    def cost(o):
        ix = {u: i for i, u in enumerate(o)}
        return misplaced([(ix[u], k) for u, k in seq])
    for t in range(4):
        o = sorted(pos, key=lambda u: pos[u][len(pos[u]) // 2] if t == 0 else r.choice(pos[u]))
        c, better = cost(o), True
        while better:
            better = False
            for i in range(len(o)):
                for j in range(len(o)):
                    p = o[:]
                    p.insert(j, p.pop(i))
                    d = cost(p)
                    if d < c:
                        o, c, better = p, d, True
        top = c if top is None else min(top, c)
    return top


def pairs(have, build):
    n = collections.Counter(have.values())
    return [(a, tuple(build[h])) for a, h in sorted(have.items()) if n[h] == 1 and h in build]


def results(have, builds):
    out = {}
    for c in WINDOWS:
        rows = {}
        for u, b in builds.items():
            q = [x for _, x in pairs(have[c], b[c])]
            r = random.Random(1)
            chance = min(misplaced(r.sample(q, len(q))) for _ in range(200)) if q else 0
            rows[u] = {"pairs": len(q), "units": len({x[0] for x in q}), "misplaced": misplaced(q),
                       "any_unit_order": any_order(q) if q and int(u) <= ANY_MAX else None, "best_of_200_shuffles": chance}
        out[c] = {"functions": len(have[c]), "builds": rows, "verdict": verdict(rows)}
    return out


def objects(have, build, marks):
    """Address span of every unit in #115, and for the known object ends (padded .eh_frame
    FDEs) whether the pairs before and after them lie in different units."""
    q, spans = pairs(have, build), {}
    for a, (u, _) in q:
        spans.setdefault(u, [a, a, 0])
        spans[u][1:] = [a, spans[u][2] + 1]
    ends = {}
    for m in marks:
        i = bisect.bisect_right([a for a, _ in q], m)
        if 0 < i < len(q):
            ends[hex(m)] = [q[i - 1][1][0], q[i][1][0]]
    return {"units": {str(u): [hex(x[0]), hex(x[1]), x[2]] for u, x in sorted(spans.items())}, "object_ends": ends}


def verdict(rows):
    if min(r["pairs"] for r in rows.values()) < MIN_PAIRS:
        return "not judged: too few pairs"
    share = sorted((r["misplaced"] / r["pairs"], int(u)) for u, r in rows.items())
    if share[0][0] > MAX_SHARE:
        return "undecided: no build reproduces the order"
    low = sorted(u for s, u in share if math.isclose(s, share[0][0]))
    return "units " + " ".join(map(str, low)) + (" supported" if len(low) == 1 else " fit equally")


def main(argv):
    b = O.C.load()
    have, f = node(b), HERE / "builds.json"
    if argv[:1] == ["--variants"]:
        g = HERE / "variants.json"
        doc = json.loads(g.read_text(encoding="utf-8")) if g.exists() else {}
        for name, root in (a.split("=", 1) for a in argv[1:]):
            q = {c: [x for _, x in pairs(have[c], m)] for c, m in read_build(root)[0].items()}
            doc[name] = {c: [len(x), misplaced(x)] for c, x in q.items()}
            print(name, doc[name])
        g.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        return doc
    raw = json.loads(f.read_text(encoding="utf-8")) if f.exists() else {}
    for r, u in (a.rsplit("=", 1) for a in argv if "=" in a):
        got, own = read_build(r)
        raw[u] = {"own": own, "bodies": {c: {h: v for h, v in sorted(m.items()) if h in set(have[c].values())}
                                         for c, m in got.items()}}
        f.write_text(json.dumps(raw, separators=(",", ":"), sort_keys=True) + "\n", encoding="utf-8")
    raw = {u: raw[u] for u in sorted(raw, key=int)}
    doc = results(have, {u: x["bodies"] for u, x in raw.items()})
    for c, x in doc.items():
        for u, r in x["builds"].items():
            r["own_functions"], r["own_misplaced"] = raw[u]["own"][c]
        print(f"{c}: {x['functions']} functions; {x['verdict']}")
        for u, r in x["builds"].items():
            print(f"   {u:>3s} units: {r['pairs']:3d} pairs in {r['units']:2d}, misplaced {r['misplaced']:3d}, "
                  f"any unit order {'-' if r['any_unit_order'] is None else r['any_unit_order']!s:>3s}, best shuffle {r['best_of_200_shuffles']}, own order {r['own_misplaced']} of {r['own_functions']}")
    marks = [int(r["start"], 16) for r in csv.DictReader(
        open(HERE.parent / "RE-002-i11364-fde-object-boundaries/boundaries.tsv"), delimiter="\t")]
    for c in doc:
        lo, hi = WINDOWS[c]
        doc[c]["at_16"] = objects(have[c], raw["16"]["bodies"][c], [m for m in marks if lo <= m <= hi])
        print(c, "known object ends (unit before, unit after):", doc[c]["at_16"]["object_ends"])
    if "--write" in argv:
        (HERE / "results.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return doc


if __name__ == "__main__":
    main(sys.argv[1:])
