#!/usr/bin/env python3
"""Recompute objects.json from the pinned #115 binary and check the packet's claims.

    python3 verify.py [--harness OUT REQUESTS=UNITS ...]

Needs capstone and numpy. Nothing is executed. --harness recomputes harness.json from
build roots (harness.py --build, cgu_build.sh)."""
import hashlib
import json
import random
import sys
from pathlib import Path

import objects as O

HERE = Path(__file__).resolve().parent


def require(ok, what):
    if not ok:
        raise SystemExit("FAILED: " + what)


def main(argv):
    raw = json.loads((HERE / "names.json").read_text())
    names = {int(a, 16): raw["keys"][i] for a, i in raw["functions"].items()}
    b = O.C.load()
    doc = json.loads(json.dumps(O.census(b, names)))
    rec = json.loads((HERE / "objects.json").read_text())
    require(doc == rec, "objects.json differs from the binary")
    w = {x["window"]: x for x in doc["crate_ranges"]}
    require(all(v == 16 for v in w["base"]["passes"].values()), "base: 16 passes at every penalty")
    for k in ("node-bin", "l1", "node"):
        require(all(16 <= v <= 20 for v in w[k]["passes"].values()), k + " passes")
        require(min(w[k]["passes"].values()) in (16, 17), k + " passes at the highest penalty")
    ends = sum(len(x["padding"]["object_ends"]) for x in w.values())
    near = sum(x["padding"]["near"] for x in w.values())
    require((near, ends) == (29, 33), f"known object ends near a pass start: {near} of {ends}")
    print("known object ends within 7 named functions of a pass start:", near, "of", ends,
          "by chance", {k: x["padding"]["chance"] for k, x in w.items()})
    print("objects.json recomputed:", {k: x["passes"] for k, x in w.items()})

    # Mutations of the base window (names in memory only).
    s = O.C.sections(b)
    _, ta, to, _ = s[".text"]
    lo, hi = (int(w["base"][k], 16) for k in ("start", "end"))
    fn = [(a, z) for a, z in O.functions(b) if lo <= a < hi]
    cand = O.candidates([names.get(a) for a, _ in fn], [O.body(b[a - ta + to:a - ta + to + z], a) for a, z in fn])
    count = lambda c: len(O.passes(c, 16)[0])  # noqa: E731
    st = O.passes(cand, 16)[0] + [len(cand)]
    cut = [count(cand[:i] + cand[j:]) for i, j in zip(st, st[1:])]
    require(sorted(cut) == [14] + [15] * 15, "removing any one object lowers the count: " + str(cut))
    dup = [count(cand[:j] + cand[i:j] + cand[j:]) for i, j in zip(st, st[1:])]
    require(dup == [17] * 16, "repeating any one object gives 17: " + str(dup))
    mixed = cand[:]
    random.Random(1).shuffle(mixed)
    print("base controls: one object removed 15 (once 14), one repeated 17, shuffled order", count(mixed), "reversed", count(cand[::-1]))
    require(count(mixed) != 16 and len(O.passes(mixed, 16)[1]) > 5 * len(O.passes(cand, 16)[1]), "shuffled order")

    h = json.loads((HERE / "harness.json").read_text())
    require(all(x["text_object_order_descents"] == 0 for x in h), "object order in .text")
    require(all(x["name_order_inversions_inside_objects"] <= .011 * x["functions"] for x in h), "name order inside objects")
    probe = {x["units"]: x for x in h if x["crate"] == "requests"}
    got = {u: sorted(n for lam in ("8", "10") for n, _ in x["passes_and_true_starts"][lam]) for u, x in probe.items()}
    print("module probe, penalties 8 and 10:", {u: (g[0], g[-1], "of", probe[u]["objects_in_link"]) for u, g in got.items()})
    require(got[8][-1] < 12 and got[16] == [15] * 6 and got[32][0] >= 24 and got[64][0] >= 48, "probe counts")
    if argv[:1] == ["--harness"]:
        import harness
        require(json.loads(json.dumps(harness.main(argv[1:]))) == h, "harness.json differs from the build roots")
        print("harness.json recomputed from", argv[1])

    assert sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (HERE / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")) == ['README.md', 'harness.json', 'harness.py', 'names.json', 'objects.json', 'objects.py', 'offline.log', 'verify.py']
    for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
        d, name = line.split(maxsplit=1)
        require(hashlib.sha256((HERE / name).read_bytes()).hexdigest() == d, "manifest " + name)
    print("MANIFEST.sha256 OK")


if __name__ == "__main__":
    main(sys.argv[1:])
