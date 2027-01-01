#!/usr/bin/env python3
"""Count the code objects of the large crates of node #115 from function order.

    python3 objects.py [--write]     # census of the pinned binary with names.json
    python3 objects.py --names       # refresh names.json from the registry labels

rustc emits the functions of one codegen unit sorted by symbol name and the linker keeps
object order (harness.py checks both on builds with known objects). So the functions of
one object form one ascending pass over the symbol names, and a new object restarts it.
`passes` splits a function sequence into the cheapest set of ascending passes: every
pass after the first costs `lam`, every named function that does not fit its pass costs 1.
The .eh_frame padding marks (known object ends) are not used for the split; they check it.
"""
import bisect
import collections
import csv
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

import capstone
import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-002-i11391-location-copy-census"))
import census as C  # noqa: E402

LAMS = (8, 10, 12, 16, 20)
NEAR = 7
# (window, first function, first function after it). The bounds are where the runs of the
# neighbouring dependency crates end and start again; README "Windows".
WINDOWS = [("base", 0x146B5B0, 0x1607640),
           ("node-bin", 0x17B0BC0, 0x2E4DAC0),
           ("l1", 0x2F340B0, 0x47359E0),
           ("node", 0x47882D0, 0x5BA7D60)]
VISITOR = "_ZN10serde_core2de7Visitor"


def functions(b):
    """(start, size) of every FDE, in address order, from .eh_frame_hdr."""
    s = C.sections(b)
    _, ha, ho, _ = s[".eh_frame_hdr"]
    _, ea, eo, _ = s[".eh_frame"]
    n, = struct.unpack_from("<I", b, ho + 8)
    out = []
    for i in range(n):
        st, fd = struct.unpack_from("<ii", b, ho + 12 + 8 * i)
        out.append((ha + st, struct.unpack_from("<I", b, ha + fd - ea + eo + 12)[0]))
    return out


def body(code, start):
    """Digest of the code with rel32 call/jump targets and RIP displacements masked."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = []
    for ad, sz, _, op in md.disasm_lite(code, start):
        raw = code[ad - start:ad - start + sz]
        if sz == 5 and raw[0] in (0xE8, 0xE9):
            t = ad + 5 + struct.unpack("<i", raw[1:])[0]
            out.append(raw if raw[0] == 0xE9 and start <= t < start + len(code) else raw[:1])
        elif "[rip" in op:
            m = re.search(r"\[rip ([+-]) (0x[0-9a-f]+|\d+)\]", op)
            k = raw.rfind(struct.pack("<i", int(m[2], 0) * (1 if m[1] == "+" else -1)))
            out.append(raw[:k] + b"RIPR" + raw[k + 4:])
        else:
            out.append(raw)
    return hashlib.blake2b(b"".join(out), digest_size=8).hexdigest()


def coarse(sym):
    """Symbol path without the hash; all core::ptr items (drop glue) are one key."""
    if sym.startswith("_ZN4core3ptr"):
        return "_ZN4core3ptr"
    m = re.search(r"17h[0-9a-f]{16}E", sym)
    return sym[:m.start()] if m else sym.split(".llvm")[0]


def usable(key):
    """Default methods of serde's Visitor are dropped: a derived Visitor impl has the same
    body under a local symbol, so a label from another build does not give the sort key."""
    return bool(re.match(r"_ZN\d", key)) and not key.startswith(VISITOR)


def candidates(names, bodies, cap=6):
    """Every function may carry any name seen on an identical masked body (at most cap)."""
    by = collections.defaultdict(set)
    for k, h in zip(names, bodies):
        if k:
            by[h].add(k)
    return [sorted(by[h]) if h in by and len(by[h]) <= cap else ([k] if k else [])
            for k, h in zip(names, bodies)]


def passes(cand, lam, skip=1.0):
    """Indices that start a pass, indices that do not fit, cost."""
    idx = [i for i, c in enumerate(cand) if c]
    rank = {k: r + 1 for r, k in enumerate(sorted({k for c in cand for k in c}))}
    best = np.full(len(rank) + 1, 1e18)
    best[0] = 0
    trace = []
    for n, i in enumerate(idx):
        opened = None
        if n:
            h = int(best.argmin())
            if best[h] + lam < best[0]:
                best[0], opened = best[h] + lam, h
        take = []
        for q in sorted((rank[k] for k in cand[i]), reverse=True):
            p = int(best[:q + 1].argmin())
            take.append((q, p, float(best[p])))
        best += skip
        back = {}
        for q, p, v in take:
            if v <= best[q]:
                best[q] = v
                back[q] = p
        trace.append((opened, back))
    s = int(best.argmin())
    cost, starts, misfit = float(best[s]), [], []
    for n in range(len(idx) - 1, -1, -1):
        opened, back = trace[n]
        if s in back:
            s = back[s]
        else:
            misfit.append(idx[n])
        if s == 0 and opened is not None:
            starts.append(idx[n])
            s = opened
    return [0] + starts[::-1], misfit[::-1], cost


def mark_checks(marks, addr, cand, starts):
    """Known object ends (padded .eh_frame FDEs) against the pass starts: distance in named
    functions from the function after each end to the nearest start or the window end."""
    named = [i for i, c in enumerate(cand) if c]
    edge = [bisect.bisect_left(named, i) for i in starts] + [len(named)]
    dist = [min((abs(e - bisect.bisect_right(named, addr.index(m))), e) for e in edge)[0] for m in marks]
    near = sum(min(abs(e - x) for e in edge) <= NEAR for x in range(len(named)))
    return {"object_ends": {hex(m): d for m, d in zip(marks, dist)}, "near": sum(d <= NEAR for d in dist),
            "chance": round(near / len(named), 4)}


def registry_names(b):
    """Symbol names in the registry labels (reviewed matches of other packets). A name whose
    crate has no panic Location in #115 comes from a comparison harness and is dropped."""
    known = {C.crate(f).split(":")[-1].replace("-", "_") for _, f, _, _ in C.locations(b)} | {"core", "alloc", "std"}

    def in_node(k):
        n = re.match(r"_ZN(\d+)", k)
        rest = k[n.end():]
        return not re.search(r"node115|harness|probe", rest) if rest.startswith("_$LT$") else rest[:int(n[1])] in known
    sys.path.insert(0, str(ROOT / "tools"))
    import byte_progress
    out = {}
    for w in byte_progress.load_registry(ROOT)["windows"]:
        m = re.search(r"_ZN[\w$.]+", w["label"])
        if w["target"] == "node115" and m and any(lo <= w["start"] < hi for _, lo, hi in WINDOWS):
            k = coarse(m[0])
            if usable(k) and in_node(k):
                out[w["start"]] = k
    return out


def census(b, names):
    fns = functions(b)
    s = C.sections(b)
    _, ta, to, _ = s[".text"]
    marks = [int(r["start"], 16) for r in csv.DictReader(
        open(HERE.parent / "RE-002-i11364-fde-object-boundaries/boundaries.tsv"), delimiter="\t")]
    # Not "windows": the dependency censuses read rows of that key in any packet as claimed comparison windows.
    doc = {"target_sha256": C.SHA, "lams": list(LAMS), "crate_ranges": []}
    for name, lo, hi in WINDOWS:
        w = [(a, z) for a, z in fns if lo <= a < hi]
        assert w[0][0] == lo
        dig = [body(b[a - ta + to:a - ta + to + z], a) for a, z in w]
        cand = candidates([names.get(a) for a, _ in w], dig)
        by_lam = {}
        for lam in LAMS:
            starts, misfit, cost = passes(cand, lam)
            by_lam[lam] = (starts, misfit)
        starts, misfit = by_lam[16]
        ends = starts[1:] + [len(w)]
        rows = []
        for i, j in zip(starts, ends):
            ks = [cand[x][0] for x in range(i, j) if cand[x] and x not in set(misfit)]
            rows.append({"start": hex(w[i][0]), "functions": j - i, "bytes": (w[j][0] if j < len(w) else hi) - w[i][0],
                         "named": sum(1 for x in range(i, j) if cand[x]),
                         "misfits": sum(i <= x < j for x in misfit),
                         "drop_glue": sum(cand[x] == ["_ZN4core3ptr"] for x in range(i, j)),
                         "first": ks[0][3:40] if ks else "", "last": ks[-1][3:40] if ks else ""})
        inside = [m for m in marks if lo <= m < hi]
        doc["crate_ranges"].append({
            "window": name, "start": hex(lo), "end": hex(hi), "functions": len(w),
            "named": sum(1 for c in cand if c), "passes": {str(x): len(v[0]) for x, v in by_lam.items()},
            "misfits": {str(x): len(v[1]) for x, v in by_lam.items()},
            "padding": mark_checks(inside, [a for a, _ in w], cand, starts), "objects": rows})
    return doc


def main(argv):
    b = C.load()
    if "--names" in argv:
        n = registry_names(b)
        ks = sorted(set(n.values()))
        ix = {k: i for i, k in enumerate(ks)}
        (HERE / "names.json").write_text(json.dumps(
            {"keys": ks, "functions": {hex(a): ix[k] for a, k in sorted(n.items())}}, separators=(",", ":"), sort_keys=True) + "\n")
    raw = json.loads((HERE / "names.json").read_text())
    doc = census(b, {int(a, 16): raw["keys"][i] for a, i in raw["functions"].items()})
    if "--write" in argv:
        (HERE / "objects.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    for w in doc["crate_ranges"]:
        print(f"{w['window']:9s} {w['start']}..{w['end']} functions {w['functions']} named {w['named']} passes {w['passes']} "
              f"misfits@16 {w['misfits']['16']}; object ends near a start {w['padding']['near']} of "
              f"{len(w['padding']['object_ends'])} (chance {w['padding']['chance']})")
        if "-v" in argv:
            for r in w["objects"]:
                print("   ", *r.values())
    return doc


if __name__ == "__main__":
    main(sys.argv[1:])
