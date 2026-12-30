#!/usr/bin/env python3
"""Replay RE-002-i11391-location-copy-census.

    python3 verify.py [ROOT=UNITS ...]

1. census.py on the pinned #115 binary reproduces census.json exactly.
2. Controls on #115: raising the line number of one of the 11 l1 copies of
   serde_json read.rs:570:9 (in memory) lowers that window's count to 10 and changes
   the census; min_objects behaves as stated on fixed sequences.
3. harness-control.json: no object holds a duplicate record, linked records follow
   object-name order, and no crate's bound exceeds its object count. For each
   ROOT=UNITS given (default work/i11391-dupb/{4,8,16,64} when present) the control
   is recomputed and must equal the recorded entry; the linked sequence must not fit
   the reversed object order.
4. xref-control.json: code in a post-ThinLTO object references Locations of other
   objects (recomputed from work/i11391-pairs/base, a 16-unit root, when present).
5. MANIFEST.sha256.
"""
import hashlib
import json
import os
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import census as C  # noqa: E402


def require(ok, msg):
    if not ok:
        raise SystemExit("FAILED: " + msg)


def main(argv):
    b = C.load()
    doc = C.census(C.locations(b), {p for *_, p in C.locations(b, True)})
    want = json.loads((HERE / "census.json").read_text())
    require(doc == want, "census.json differs from the pinned binary")
    w = {x["window"]: x for x in doc["windows"]}
    require((w["l1"]["max_copies"], w["l1"]["min_objects"]) == (11, 11), "l1 window bound 11")
    require(w["node-bin"]["min_objects"] == 8, "node-bin window bound 8")
    require(doc["file_names"] == doc["file_name_pointers"], "one name string per file")
    require(max(x["min_objects"] for x in doc["windows"]) <= 16, "no window bound above 16")
    print("#115 census reproduced:", {k: (v["max_copies"], v["min_objects"]) for k, v in w.items()})

    # Control: one of the 11 l1 copies gets another line number.
    s = C.sections(b)
    _, da, doff, _ = s[".data.rel.ro"]
    rec = int(w["l1"]["max_content_records"][1], 16)
    o = doff + rec - da + 16
    bad = bytearray(b)
    struct.pack_into("<I", bad, o, struct.unpack_from("<I", b, o)[0] + 1)
    d2 = C.census(C.locations(bytes(bad)), {p for *_, p in C.locations(bytes(bad), True)})
    w2 = {x["window"]: x for x in d2["windows"]}
    require(w2["l1"]["max_copies"] == 10 and d2 != doc, "mutation control")
    require([C.min_objects(list(x)) for x in ("abab", "aaa", "abc", "abcab")] == [2, 3, 1, 2], "min_objects control")
    print("controls: mutated l1 copy -> 10 copies; min_objects fixed cases")

    hc = json.loads((HERE / "harness-control.json").read_text())
    require(all(h["duplicates_inside_one_object"] == 0 and h["linked_in_object_name_order"]
                and h["bound_never_exceeds_objects"] for h in hc), "harness-control invariants")
    roots = [a for a in argv if "=" in a] or [f"{HERE.parents[2]}/work/i11391-dupb/{n}={n}" for n in (4, 8, 16, 64)
                                              if os.path.isdir(f"{HERE.parents[2]}/work/i11391-dupb/{n}")]
    if roots:
        import harness_control as H
        rec = {h["units"]: h for h in hc}
        for a in roots:
            r, n = a.split("=")
            got = H.control(r, n)
            require(got == rec[n], f"harness control {n} differs")
            import glob
            objs = sorted(glob.glob(os.path.join(r, "release/deps/requests-*-cgu.*.rcgu.o.rcgu.o")), reverse=True)
            rev = [x for p in objs for x in H.obj_locs(p)]
            linked = [(f, l, c) for _, f, l, c in C.locations(Path(r, "release/requests").read_bytes())]
            require(not H.is_subsequence(linked, rev), f"reversed-order control {n}")
            print(f"harness {n}: recomputed control equal; reversed object order rejected")
    else:
        print("harness roots absent: recorded control only")

    # Upper-bound rule rejected: code references Locations of other objects.
    xc = json.loads((HERE / "xref-control.json").read_text())
    require(all(x["cross_object_refs"] > 0 for x in xc), "cross-object Location references recorded")
    xroot = HERE.parents[2] / "work/i11391-pairs/base"
    if xroot.is_dir():
        import xref_control as X
        require(X.control(str(xroot), "16") == next(x for x in xc if x["units"] == "16"), "xref control differs")
        print("xref control recomputed from", xroot.relative_to(HERE.parents[2]))
    print("xref control:", [(x["units"], x["same_object_refs"], x["cross_object_refs"]) for x in xc])

    assert sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (HERE / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")) == ['README.md', 'census.json', 'census.py', 'harness-control.json', 'harness_control.py', 'verify.py', 'xref-control.json', 'xref_control.py']
    for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
        h, name = line.split(maxsplit=1)
        require(hashlib.sha256((HERE / name).read_bytes()).hexdigest() == h, "manifest " + name)
    print("MANIFEST.sha256 OK")


if __name__ == "__main__":
    main(sys.argv[1:])
