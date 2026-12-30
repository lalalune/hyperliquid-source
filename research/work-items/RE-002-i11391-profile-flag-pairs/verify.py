#!/usr/bin/env python3
"""Replay RE-002-i11391-profile-flag-pairs.

    python3 verify.py [BUILD_ROOT [BUILD_ROOT2]]

1. Recorded result (pairs.json, no build needed): base reproduces 229 of the 250
   records and every standard-library Location record it emits occurs in #115;
   debug-assertions and panic-abort reproduce at most 14, and none of the
   Location records only they emit occurs in #115; no corrupted record target
   is reproduced.
2. #115 side, no build needed: the 49 debug-assertion-only Location contents and the
   panic_abort one are absent from the pinned binary's records; a control that
   plants one of them (in memory, over a #115 std record of the same file) is
   detected.
3. With build roots (default work/i11391-pairs and work/i11391-pairs2 when present):
   pair_compare.py recomputes pairs.json exactly from each root.
4. MANIFEST.sha256.
"""
import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "research/work-items/RE-002-i11391-location-copy-census"))
import census as C  # noqa: E402


def require(ok, msg):
    if not ok:
        raise SystemExit("FAILED: " + msg)


def main(argv):
    doc = json.loads((HERE / "pairs.json").read_text())
    v = doc["variants"]
    b, da, pa = v["base"], v["debug-assertions"], v["panic-abort"]
    require(b["records_reproduced"] == 229 and b["std_locations"] == b["std_locations_in_node115"],
            "base: 229 records and all std Locations in #115")
    for name, x in (("debug-assertions", da), ("panic-abort", pa)):
        require(x["records_reproduced"] <= 14, name + " reproduces at most 14 records")
        require(x["std_locations_not_in_base"] > 0 and not x["std_locations_not_in_base_in_node115"],
                name + ": its own Location records are absent from #115")
        require(x["fdes_matched_by_base_only"] > 500 * max(1, x["fdes_matched_by_variant_only"]),
                name + ": base-only FDE matches dominate")
    require(all(x["corrupted_first_byte_reproduced"] == 0 for x in v.values()), "corruption control")
    print("recorded:", {k: (x["records_reproduced"], x["fdes_matched"], x["std_locations_not_in_base"])
                        for k, x in v.items()})

    # #115 side: variant-only Location contents are absent; a planted one is found.
    blob = C.load()
    recs = C.locations(blob)
    have = {(f.split("/library/")[-1], l, c) for _, f, l, c in recs if f.startswith("/rustc/")}
    only = []
    for x in (da, pa):
        for s in x["std_locations_not_in_base_list"]:
            f, l, c = s.rsplit(":", 2)
            only.append((f, int(l), int(c)))
    require(not any(o in have for o in only), "a variant-only Location occurs in #115")
    f0, l0, c0 = next(o for o in only if any(h[0] == o[0] for h in have))
    a = next(a for a, f, _, _ in recs if f.startswith("/rustc/") and f.split("/library/")[-1] == f0)
    s = C.sections(blob)
    _, dva, doff, _ = s[".data.rel.ro"]
    bad = bytearray(blob)
    struct.pack_into("<II", bad, doff + a - dva + 16, l0, c0)
    planted = {(f.split("/library/")[-1], l, c) for _, f, l, c in C.locations(bytes(bad)) if f.startswith("/rustc/")}
    require((f0, l0, c0) in planted, "planted-record control")
    print(f"#115: {len(only)} variant-only Locations absent; planted {f0}:{l0}:{c0} at {hex(a)} detected")

    # Every FDE only a variant reproduces has no LSDA (CIE augmentation without 'L'), so it has
    # no landing pad; #115 has 52,682 FDEs with one.
    only_fdes = {int(s.split("+")[0], 16) for x in (da, pa) for s in x["fdes_matched_by_variant_only_list"]}
    frames = subprocess.run(["readelf", "--debug-dump=frames", str(ROOT / "artifacts/node/115/hl-node")],
                            capture_output=True, text=True, check=True).stdout
    aug, cie_of, lsda = {}, {}, 0
    cur = None
    for line in frames.splitlines():
        p = line.split()
        if len(p) >= 4 and p[3] == "CIE":
            cur = ("cie", int(p[0], 16))
        elif len(p) >= 6 and p[3] == "FDE":
            cur = ("fde", int(p[5].split("=")[1].split("..")[0], 16))
            cie_of[cur[1]] = int(p[4].split("=")[1], 16)
        elif p[:1] == ["Augmentation:"] and cur and cur[0] == "cie":
            aug[cur[1]] = p[1].strip('"')
    lsda = sum(1 for c in cie_of.values() if "L" in aug[c])
    require(only_fdes and all(f in cie_of and "L" not in aug[cie_of[f]] for f in only_fdes),
            "variant-only FDEs without LSDA")
    print(f"#115: {len(only_fdes)} variant-only FDEs have no LSDA; {lsda} FDEs use an LSDA CIE")

    roots = argv or [str(ROOT / d) for d in ("work/i11391-pairs", "work/i11391-pairs2")
                     if os.path.isdir(ROOT / d / "base")]
    if roots:
        r = subprocess.run([sys.executable, "-B", str(HERE / "pair_compare.py"), *roots])
        require(r.returncode == 0, "pair_compare.py replay")
        print("replayed from", len(roots), "build root(s)")
    else:
        print("build roots absent: recorded result only")

    assert sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (HERE / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")) == ['README.md', 'pair_build.sh', 'pair_compare.py', 'pairs.json', 'verify.py']
    for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
        h, name = line.split(maxsplit=1)
        require(hashlib.sha256((HERE / name).read_bytes()).hexdigest() == h, "manifest " + name)
    print("MANIFEST.sha256 OK")


if __name__ == "__main__":
    main(sys.argv[1:])
