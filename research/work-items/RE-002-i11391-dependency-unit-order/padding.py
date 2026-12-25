#!/usr/bin/env python3
"""Where does the .eh_frame padding mark stand inside an object?

    python3 padding.py ROOT=UNITS ...   # read the objects of build.sh roots, write padding.json
    python3 padding.py                  # apply the rule to #115 with the committed files

RE-002-i11364-fde-object-boundaries shows that only the last FDE of an object can carry four
extra padding bytes, and calls its function the end of the object. LLVM groups the FDEs of an
object by CIE, so the last FDE need not belong to the last function. This script measures both
statements on ThinLTO objects, whose functions stand in their own sections in link order."""
import bisect
import collections
import csv
import glob
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import order as R  # noqa: E402


def records(d):
    """(offset, offset of its CIE or None for a CIE, trailing nops) of an .eh_frame.
    A final 2e 00 is DW_CFA_GNU_args_size 0, so its zero byte is not a nop."""
    o = 0
    while o + 4 <= len(d):
        n, = struct.unpack_from("<I", d, o)
        if not n:
            break
        c, = struct.unpack_from("<I", d, o + 4)
        r = d[o + 17 + d[o + 16]:o + 4 + n] if c else b""  # call frame instructions
        yield o, (o + 4 - c if c else None), len(r) - len(r.rstrip(b"\0")) - r.rstrip(b"\0").endswith(b"\x2e")
        o += 4 + n


def personality(d, cie):
    return b"P" in d[cie + 9:d.index(b"\0", cie + 9)]


def sections(b):
    off, = struct.unpack_from("<Q", b, 40)
    n = struct.unpack_from("<H", b, 60)[0]
    return [struct.unpack_from("<IIQQQQIIQQ", b, off + 64 * i) for i in range(n)]


def read_object(p):
    """FDEs of a relocatable object in record order: (text section, personality, nops)."""
    b = Path(p).read_bytes()
    s, by = sections(b), {}
    rel = sym = eh = None
    for i, x in enumerate(s):
        if x[1] == 2:
            sym = x
        name = b[s[struct.unpack_from("<H", b, 62)[0]][4] + x[0]:][:32].split(b"\0")[0]
        if name == b".eh_frame":
            eh = b[x[4]:x[4] + x[5]]
        elif name == b".rela.eh_frame":
            rel = x
    if eh is None or rel is None:
        return []
    for o in range(rel[4], rel[4] + rel[5], 24):
        at, info, _ = struct.unpack_from("<QQq", b, o)
        by[at] = struct.unpack_from("<H", b, sym[4] + 24 * (info >> 32) + 6)[0]
    return [(by[o + 8], personality(eh, c), z) for o, c, z in records(eh) if c is not None]


def read_root(root):
    n = collections.Counter()
    for p in glob.glob(f"{root}/release/deps/dep_units-*.rcgu.o"):
        f = read_object(p)
        if not f:
            continue
        n["objects"] += 1
        last, kinds = max(x[0] for x in f), [x[1] for x in f]
        n["both_kinds"] += len(set(kinds)) == 2
        n["plain_before_personality"] += kinds == sorted(kinds)
        n["marks_not_on_last_fde"] += sum(x[2] >= 4 for x in f[:-1])
        if f[-1][2] >= 4:
            n["marked"] += 1
            n["mark_on_last_function"] += f[-1][0] == last
            later = [k for s, k, _ in f if s > f[-1][0]]
            n["functions_after_mark"] += len(later)
            n["personality_after_mark"] += sum(later)
    return dict(sorted(n.items()))


def node_marks(b):
    """{function: personality} of all FDEs of #115 and the functions with the padding mark."""
    s = R.O.C.sections(b)
    _, ha, ho, _ = s[".eh_frame_hdr"]
    _, ea, eo, ez = s[".eh_frame"]
    d, kind, marks = b[eo:eo + ez], {}, []
    n, = struct.unpack_from("<I", b, ho + 8)
    at = {ha + f - ea: ha + a for a, f in struct.iter_unpack("<ii", b[ho + 12:ho + 12 + 8 * n])}
    memo = {}
    for o, c, z in records(d):
        if c is not None:
            kind[at[o]] = memo.setdefault(c, personality(d, c))
            if z >= 4:
                marks.append(at[o])
    return kind, sorted(marks)


def border(m, kind, fns):
    """The object that holds the marked function m ends before the function returned here."""
    i = bisect.bisect_right(fns, m)
    while kind[m] and i < len(fns) and not kind[fns[i]]:
        i += 1
    return fns[i] if i < len(fns) else None


def node(b):
    """Every mark in the tokio and chrono windows, against the units of the pairs."""
    kind, marks = node_marks(b)
    fns, have = sorted(kind), R.node(b)
    raw = json.loads((HERE / "builds.json").read_text())["16"]["bodies"]
    out = {"marks": len(marks), "personality_marks": sum(kind[m] for m in marks), "rows": []}
    out["not_followed_by_personality"] = sum(kind[m] and border(m, kind, fns) != fns[bisect.bisect_right(fns, m)]
                                             for m in marks[:-1])
    for c in ("tokio", "chrono"):
        q = R.pairs(have[c], raw[c])
        ad = [a for a, _ in q]
        for m in (m for m in marks if R.WINDOWS[c][0] <= m <= R.WINDOWS[c][1]):
            i, e = bisect.bisect_right(ad, m), border(m, kind, fns)
            j = bisect.bisect_left(ad, e)
            if i and j < len(ad):
                out["rows"].append({"crate": c, "mark": hex(m), "personality": kind[m], "border_at_or_before": hex(e),
                                    "unit_before": q[i - 1][1][0], "next_pair": q[i][1][0], "unit_from_border": q[j][1][0]})
    return out, marks


def starts(b):
    """Pass starts of RE-002-i11391-object-order (penalty 16) against the corrected place of the
    33 object ends in its windows. A start agrees when it is the first named function after
    the mark, the first one from `border` on, or lies between them. `chance` is the share of
    equally long stretches of the window that hold a start."""
    O, (kind, marks) = R.O, node_marks(b)
    fns, raw = sorted(kind), json.loads((O.HERE / "names.json").read_text())
    names = {int(a, 16): raw["keys"][i] for a, i in raw["functions"].items()}
    s = O.C.sections(b)
    _, ta, to, _ = s[".text"]
    rows, chance = [], 0
    for name, lo, hi in O.WINDOWS:
        w = [(a, z) for a, z in O.functions(b) if lo <= a < hi]
        ad = [a for a, _ in w]
        cand = O.candidates([names.get(a) for a in ad], [O.body(b[a - ta + to:a - ta + to + z], a) for a, z in w])
        named = [i for i, c in enumerate(cand) if c]
        edge = [bisect.bisect_left(named, i) for i in O.passes(cand, 16)[0]] + [len(named)]
        for m in (m for m in marks if lo <= m < hi):
            e = border(m, kind, fns)
            x = bisect.bisect_right(named, ad.index(m))
            y = bisect.bisect_left(named, bisect.bisect_left(ad, e))
            d = min(max(x - g, g - y, 0) for g in edge)
            rows.append([name, hex(m), hex(e), y - x, min(abs(g - x) for g in edge), d])
            chance += sum(any(p <= g <= p + y - x for g in edge) for p in range(len(named))) / len(named)
    return {"columns": ["window", "mark", "border_at_or_before", "named_functions_between", "distance_from_mark",
                        "distance_corrected"], "rows": rows, "expected_by_chance": round(chance, 2),
            "agree": sum(r[5] == 0 for r in rows), "agree_uncorrected": sum(r[4] == 0 for r in rows)}


def main(argv):
    b = R.O.C.load()
    f = HERE / "padding.json"
    doc = json.loads(f.read_text()) if f.exists() else {}
    if argv:
        doc["builds"] = {u: read_root(r) for r, u in (a.rsplit("=", 1) for a in argv)}
    doc["node"], marks = node(b)
    doc["object_order_starts"] = starts(b)
    known = [int(r["start"], 16) for r in csv.DictReader(
        open(HERE.parent / "RE-002-i11364-fde-object-boundaries/boundaries.tsv"), delimiter="\t")]
    assert marks == sorted(known), "the marks differ from RE-002-i11364-fde-object-boundaries"
    if argv:
        f.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    print(json.dumps(doc, indent=1, sort_keys=True))
    return doc


if __name__ == "__main__":
    main(sys.argv[1:])
