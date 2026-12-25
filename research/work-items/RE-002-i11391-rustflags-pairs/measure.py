#!/usr/bin/env python3
"""Compare builds that differ in one compiler flag with node #115.

    python3 measure.py OUT ...   # directories of build.sh: writes records.json, then results.json
    python3 measure.py           # results.json from records.json and the pinned binary

order   misplaced pairs of all pairs in the 14 dependency windows of
        RE-002-i11391-unset-codegen-units, with that packet's pairing and count
own     functions of the build itself that are out of the predicted order (control)
code    functions of #115 (at least 32 bytes) whose masked body occurs in the build, with the
        difference from `base`"""
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("unset", HERE.parent / "RE-002-i11391-unset-codegen-units/compare.py")
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)
R = C.R


class Node:
    def __init__(self):
        b = R.O.C.load()
        fns = [(a, z) for a, z in R.O.functions(b) if z >= R.MIN_BYTES]
        self.body, self.size, self.window = R.digests(b, fns), dict(fns), R.node(b)


def record(root, node):
    x = Path(root, "release/dep_units").read_bytes()
    g = set(R.digests(x, [(a, z) for a, z in R.O.functions(x) if z >= R.MIN_BYTES]).values())
    got, own = R.read_build(root)
    return {"own": [sum(v[i] for v in own.values()) for i in (1, 0)], "code": sorted(g & set(node.body.values())),
            "order": {c: {h: v for h, v in sorted(m.items()) if h in set(node.window[c].values())} for c, m in got.items()}}


def results(raw, node):
    hits = {n: {a for a, h in node.body.items() if h in set(r["code"])} for n, r in raw.items()}
    doc = {}
    for n, r in raw.items():
        order = {}
        for c in R.WINDOWS:
            q = [x for _, x in R.pairs(node.window[c], r["order"][c])]
            order[c] = [R.misplaced(q), len(q)]
        lost, new = hits["base"] - hits[n], hits[n] - hits["base"]
        doc[n] = {"order_all": [sum(v[i] for v in order.values()) for i in (0, 1)], "order": order, "own": r["own"],
                  "code": {"functions": len(hits[n]), "bytes": sum(node.size[a] for a in hits[n]), "lost": len(lost), "new": len(new),
                           "new_at": [hex(a) for a in sorted(new)][:20]}}
    return doc


def table(doc):
    for n, x in doc.items():
        q = x["code"]
        print(f"{n:17s} misplaced {x['order_all'][0]:3d} of {x['order_all'][1]}, own {x['own'][0]} of {x['own'][1]}, "
              f"#115 functions {q['functions']} (-{q['lost']} +{q['new']})", {c: v for c, v in x["order"].items() if v[0]})


if __name__ == "__main__":
    node, f = Node(), HERE / "records.json"
    if sys.argv[1:]:
        rows = {p.parent.parent.name: record(p.parent.parent, node) for d in sys.argv[1:] for p in sorted(Path(d).glob("*/release/dep_units"))}
        f.write_text(json.dumps(rows, separators=(",", ":"), sort_keys=True) + "\n")
    found = results(json.loads(f.read_text()), node)
    table(found)
    (HERE / "results.json").write_text(json.dumps(found, indent=1, sort_keys=True) + "\n")
