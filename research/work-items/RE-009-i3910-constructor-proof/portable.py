#!/usr/bin/env python3
"""Only test reproduction at a different dependency root. No target input."""
from pathlib import Path
import json
import sys

from collect import HERE, LABELS, NAMES, SHAPES, collect

assert __debug__
frozen = json.loads((HERE/"links.json").read_text())
for case in ("writer-erased-bin", "writer-bin"):
    reference = frozen["builds"]["result/"+case]
    row = collect(Path(sys.argv[1])/case, True)
    names = [json.loads(n) for n in NAMES]
    shapes = [json.loads(s) for s in SHAPES]
    assert set(reference["roots"]) == set(row["roots"])
    roots = row["roots"]
    for role, root in roots.items():
        old = reference["roots"][role]
        assert root["sizes"] == old["sizes"]
        for i, sym in enumerate(root["symbols"][:2]):
            shape, _, _ = row["sections"][str(sym)]["object"]
            oldsym = old["symbols"][i]
            oldshape = reference["sections"][str(oldsym)]["object"][0]
            assert shapes[shape] == frozen["shapes"][oldshape]
        if role == "GROUP":
            for off, key in [(39, "TXS"), (60, "NUMBERS")]:
                assert row["constructor"][str(off)] == roots[key]["pointers"][0]
            continue
        assert names[root["symbols"][0]] == frozen["names"][old["symbols"][0]]
        anchor = "BLOCKS" if role in LABELS[:3] else "ACCOUNTS"
        def offsets(data):
            a, b = data["roots"][role], data["roots"][anchor]
            return [a["pointers"][0] - b["pointers"][0], a["fde"]-b["fde"], a["lsda"]-b["lsda"]]
        assert offsets(row) == offsets(reference)
    print(case, "shape and symbol order pass")
    for role in LABELS:
        r = roots[role]
        print(role, *(hex(a) for a in (r["pointers"][0], r["fde"], r["lsda"])), names[r["symbols"][0]])
print("PASS relocated Cargo command replay, both applications")
