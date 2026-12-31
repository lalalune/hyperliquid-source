#!/usr/bin/env python3
"""Functions of node #115 that two release builds of src/hl-node reproduce.

    python3 code.py SET=PATH UNSET=PATH [--write]    # hl-node built with and without codegen-units = 16

A function of #115 (one FDE, at least 32 bytes) counts when a function of the build has the same
body after masking call targets and RIP displacements (order.digests of
RE-002-i11391-dependency-unit-order). The builds are parsed, never run."""
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-002-i11391-dependency-unit-order"))
import order as R  # noqa: E402


def main(argv):
    b = R.O.C.load()
    fns = [(a, z) for a, z in R.O.functions(b) if z >= R.MIN_BYTES]
    node, size, got, doc = R.digests(b, fns), dict(fns), {}, {}
    for name, p in (a.split("=", 1) for a in argv if "=" in a):
        x = Path(p).read_bytes()
        g = set(R.digests(x, [(a, z) for a, z in R.O.functions(x) if z >= R.MIN_BYTES]).values())
        got[name] = {a for a, h in node.items() if h in g}
        doc[name] = {"build_sha256": hashlib.sha256(x).hexdigest(), "functions_of_115": len(got[name]), "bytes": sum(size[a] for a in got[name])}
    first, second = got
    for k, s in (("only_" + first, got[first] - got[second]), ("only_" + second, got[second] - got[first])):
        doc[k] = {"functions": len(s), "bytes": sum(size[a] for a in s), "at": [hex(a) for a in sorted(s)]}
    print(json.dumps({k: {i: v for i, v in x.items() if i != "at"} for k, x in doc.items()}, indent=1, sort_keys=True))
    if "--write" in argv:
        (HERE / "code.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")


if __name__ == "__main__":
    main(sys.argv[1:])
