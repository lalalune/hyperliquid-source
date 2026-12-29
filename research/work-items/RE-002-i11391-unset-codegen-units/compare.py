#!/usr/bin/env python3
"""Was codegen-units set at all? Function order of dependency crates against node #115.

    python3 compare.py NAME=ROOT ...    # add build.sh roots to builds.json
    python3 compare.py [--write]        # results from builds.json and the pinned binary

The pairing and the count `misplaced` are those of RE-002-i11391-dependency-unit-order/order.py.
`misplaced` is compared per crate for builds that differ in codegen-units or in one feature.

The last six windows were added after `unset` had fitted the first eight. For them the
expectation "0 misplaced with codegen-units unset" was written here before any of their
distances were computed (sha2: only for the pairs of release 0.10.9). The first result was 0
for four of them and 1 for rand_chacha and sha2.

order.path drops the hash of a legacy symbol with its length prefix "17h". rustc sorts whole
names, so `refill_wide17h...` comes after `refill_wide10impl_sse41`. The build's own order showed
the same single exception for rand_chacha, so `path` here keeps the prefix."""
import collections
import json
import random
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-002-i11391-dependency-unit-order"))
import order as R  # noqa: E402

R.WINDOWS.update({"memchr": (0x4755AC0, 0x47569D0), "idna": (0x2E9EAF0, 0x2EA4130), "parking_lot": (0x5BB1A60, 0x5BB59D0),
                  "parking_lot_core": (0x5BB6070, 0x5BB6790), "rand_chacha": (0x5BB99E0, 0x5BBB630), "sha2": (0x5C5F500, 0x5C66B90)})


def path(sym):
    m = re.search(r"17h[0-9a-f]{16}E", sym)
    return sym[:m.start() + 3] if m else sym


R.path = path


def units(root):
    n = collections.defaultdict(set)
    for p in Path(root, "release/deps").glob("dep_units-*-cgu.*.rcgu.o"):
        m = re.search(r"\.(\w+)\.[0-9a-f]+-cgu\.(\d+)\.", p.name)
        if m and m[1] in R.WINDOWS:
            n[m[1]].add(int(m[2]))
    return {c: len(v) for c, v in sorted(n.items())}


def flags(root):
    """[rustc calls, calls with -C codegen-units] of the verbose cargo log."""
    calls = [s for s in Path(str(root).rstrip("/") + ".log").read_text(encoding="utf-8").splitlines() if re.search(r"Running `.*bin/rustc ", s)]
    return [len(calls), sum("codegen-units=" in s for s in calls)]


def record(root, have):
    got, own = R.read_build(root)
    return {"own": own, "units": units(root), "flags": flags(root),
            "bodies": {c: {h: v for h, v in sorted(m.items()) if h in set(have[c].values())} for c, m in got.items()}}


def results(have, raw):
    out = {}
    for name, b in raw.items():
        row = {}
        for c in R.WINDOWS:
            q = [x for _, x in R.pairs(have[c], b["bodies"].get(c, {}))]
            r = random.Random(1)
            row[c] = {"pairs": len(q), "misplaced": R.misplaced(q), "units": b["units"].get(c, 0),
                      "best_of_200_shuffles": min((R.misplaced(r.sample(q, len(q))) for _ in range(200)), default=0)}
        out[name] = {"flags": b["flags"], "own_misplaced": sum(x[1] for x in b["own"].values()), "crates": row,
                     "pairs": sum(x["pairs"] for x in row.values()), "misplaced": sum(x["misplaced"] for x in row.values())}
    return out


def table(doc):
    print(f"{'build':21s} {'all':>8s} " + " ".join(f"{c[:11]:>11s}" for c in R.WINDOWS) + "   (misplaced/pairs:units)")
    for name, x in doc.items():
        print(f"{name:21s} {x['misplaced']:>3d}/{x['pairs']:<4d} " + " ".join(f"{v['misplaced']}/{v['pairs']}:{v['units']}".rjust(11) for v in x["crates"].values()))


def main(argv):
    have, f = R.node(R.O.C.load()), HERE / "builds.json"
    raw = json.loads(f.read_text(encoding="utf-8")) if f.exists() else {}
    for name, root in (a.split("=", 1) for a in argv if "=" in a):
        raw[name] = record(root, have)
        f.write_text(json.dumps(raw, separators=(",", ":"), sort_keys=True) + "\n", encoding="utf-8")
    doc = results(have, dict(sorted(raw.items())))
    table(doc)
    if "--write" in argv:
        (HERE / "results.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return doc


if __name__ == "__main__":
    main(sys.argv[1:])
