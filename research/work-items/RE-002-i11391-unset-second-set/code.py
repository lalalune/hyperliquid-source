#!/usr/bin/env python3
"""Which functions of node #115 does the harness reproduce, with and without codegen-units?

    python3 code.py REFERENCE=ROOT NAME=ROOT ... [--write]

Every #115 function of at least MIN_BYTES is looked up by masked body (order.digests) among the
functions of each build. `only_ref` and `only_this` are the differences from the first build, per
crate, where the crate is the first path component of the build's own symbol."""
import collections
import json
import re
import sys
from pathlib import Path

import compare as K

R = K.R


def bodies(root):
    exe = Path(root, "release/dep_units")
    b, names = exe.read_bytes(), dict(R.nm(str(exe)))
    fns = [(a, z) for a, z in R.O.functions(b) if a in names and z >= R.MIN_BYTES]
    return {h: names[a] for a, h in R.digests(b, fns).items()}


def crate(sym):
    m = re.match(r"_ZN(\d+)", sym)
    if m:
        s = sym[m.end():m.end() + int(m[1])].lstrip("_").replace("$LT$", "<").replace("$RF$", "&").replace("$u20$", " ")
        return re.match(r"[<&*]*([A-Za-z0-9_]*)", s)[1] or "?"
    return "v0"


def main(argv):
    b = R.O.C.load()
    node = R.digests(b, [(a, z) for a, z in R.O.functions(b) if z >= R.MIN_BYTES])
    size, builds = dict(R.O.functions(b)), [a.split("=", 1) for a in argv if "=" in a]
    hit, doc = {}, {}
    for name, root in builds:
        g = bodies(root)
        hit[name] = {a: g[h] for a, h in node.items() if h in g}
        ref = hit[builds[0][0]]
        lost, new = sorted(set(ref) - set(hit[name])), sorted(set(hit[name]) - set(ref))
        doc[name] = {"functions": len(hit[name]), "bytes": sum(size[a] for a in hit[name]), "lost": len(lost), "new": len(new),
                     "lost_by_crate": dict(collections.Counter(crate(ref[a]) for a in lost).most_common()),
                     "new_by_crate": dict(collections.Counter(crate(hit[name][a]) for a in new).most_common()),
                     "lost_at": [hex(a) for a in lost], "new_at": [hex(a) for a in new]}
        print(name, {k: v for k, v in doc[name].items() if not k.endswith("_at")})
    if "--write" in argv:
        (K.HERE / "code.json").write_text(json.dumps(doc, indent=1) + "\n")
    return doc


if __name__ == "__main__":
    main(sys.argv[1:])
