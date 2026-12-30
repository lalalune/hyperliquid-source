#!/usr/bin/env python3
"""Replay this packet against node #115 and, when present, the relink build roots.

    python3 verify.py [BUILD_ROOT ...]

1. From the pinned binary only: .gcc_except_table precedes .rodata in the section table and
   in memory; the first LSDA in .gcc_except_table belongs to the FDE at 0x14193f0, the first
   function after the Scrt1.o _start FDE at 0x1419300 (the first Rust object in link order);
   the start-up FDE has no LSDA. A corrupted LSDA order is rejected.
2. input-order.json: every relink followed the stated rule, and the gcc-first link differs
   from #115 only in .comment and section alignment.
3. For each build root that exists (default work/i11391-order, work/i11391-order2), rerun
   order_relink.py in check mode (relinks; nothing is executed).
4. MANIFEST.sha256.
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as u  # noqa: E402


def require(ok, msg):
    if not ok:
        raise SystemExit("FAILED: " + msg)


def first_lsda_owner(fdes):
    return min((f["lsda"], s) for s, f in fdes.items() if f["lsda"] is not None)


def main(argv):
    img = u.load_target()
    names = list(img.secs)
    g, r = img.secs[".gcc_except_table"], img.secs[".rodata"]
    require(names.index(".gcc_except_table") + 1 == names.index(".rodata"), "section table order")
    require(g["address"] + g["size"] <= r["address"], ".gcc_except_table below .rodata in memory")
    lsda, owner = first_lsda_owner(img.fdes)
    require(lsda == g["address"] == 0x16C2C0, "first LSDA is the section start")
    require(owner == 0x14193F0, "first LSDA belongs to 0x14193f0")
    starts = sorted(img.fdes)
    require(starts[:2] == [0x1419300, 0x14193F0] and img.secs[".text"]["address"] == 0x1419300, "first two .text FDEs")
    require(img.fdes[0x1419300]["lsda"] is None and img.fdes[0x1419300]["end"] == 0x1419326, "_start FDE, no LSDA")
    # Control: give another function an LSDA below the first one; the owner check must move.
    bad = {s: dict(f) for s, f in img.fdes.items()}
    bad[0x141A020]["lsda"] = lsda - 4
    require(first_lsda_owner(bad)[1] != 0x14193F0, "LSDA order control")
    print("#115: .gcc_except_table before .rodata; first LSDA 0x16c2c0 -> FDE 0x14193f0 (first Rust function)")

    doc = json.loads((HERE / "input-order.json").read_text())
    require(doc["node_pair_order"] == [".gcc_except_table", ".rodata"], "recorded node order")
    require(doc["sweep_agree"] == doc["sweep_links"] == doc["rust_objects"] == len(doc["sweep"]), "sweep complete")
    require(all(x["agree"] for x in doc["sweep"]), "every relink follows the rule")
    require(doc["original_pair_order"] == [".rodata", ".gcc_except_table"], "original link order")
    require(sorted(doc["layout_gcc_first"]["differs_from_node"]) == ["comment", "section_align"], "gcc-first residue")
    print("input-order.json: sweep", doc["sweep_agree"], "of", doc["sweep_links"], "follow the rule")

    roots = argv or [str(ROOT / "work/i11391-order"), str(ROOT / "work/i11391-order2")]
    for root in roots:
        if not (Path(root) / "build.log").exists():
            print("build root absent, relink replay skipped:", root)
            continue
        if subprocess.run([sys.executable, "-B", str(HERE / "order_relink.py"), root]).returncode:
            print("FAILED: order_relink.py", root)
            return 1
    assert sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (HERE / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")) == ['README.md', 'input-order.json', 'order_build.sh', 'order_relink.py', 'verify.py']
    for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
        digest, name = line.split(maxsplit=1)
        require(hashlib.sha256((HERE / name).read_bytes()).hexdigest() == digest, "MANIFEST " + name)
    print("verify OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
