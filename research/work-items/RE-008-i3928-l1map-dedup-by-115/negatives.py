#!/usr/bin/env python3
"""Neutral and negative row types for the 0x3d98e30 dedup_by rebuild, with the verify.py flags.

Each variant edits probe.rs once and reports, for every dedup_by of this packet, its size and
whether it is relocation-qualified equal to #115. It then rebuilds the caller L1Map::from_iter
bodies 0x3c6d620 and 0x3c6d940 (registered by RE-008-i3928-l1map-extend-from-iter-115) for each variant.
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("dedup_verify", HERE / "verify.py")
v = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(v)
base = v.base

src = (HERE / "probe.rs").read_text()
ROW = "Src<(K2, std::collections::BTreeSet<Address>), 5>) -> L1Map<K2, std::collections::BTreeSet<Address>>"
assert src.count(ROW) == 1
ROW_D = "Src<(Address, (Vec<[u64; 9]>, [u64; 7])), 3>) -> L1Map<Address, (Vec<[u64; 9]>, [u64; 7])>"
assert src.count(ROW_D) == 1
CASES = [
    ("unchanged probe.rs", src),
    ("key K2(u64, Kind) with a 3-variant enum Kind", src.replace("pub struct K2(pub u64, pub bool);", "pub struct K2(pub u64, pub Kind);\n" + chr(35) + "[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]\npub enum Kind { A, B, C }")),
    ("row (u64, DropN<4>), the stand-in of the extend packet", src.replace(ROW, "Src<(u64, DropN<4>), 5>) -> L1Map<u64, DropN<4>>")),
    ("row (u64, (Vec<[u64; 9]>, [u64; 9])), the trigger_d stand-in of the extend packet", src.replace(ROW_D, "Src<(u64, (Vec<[u64; 9]>, [u64; 9])), 3>) -> L1Map<u64, (Vec<[u64; 9]>, [u64; 9])>")),
]

node = base.Node()
for title, text in CASES:
    found = v.build(text)
    print("variant:", title)
    for name, (start, end, _) in base.FUNCTIONS.items():
        code, relocations = found[name]
        target = node.read(start, end - start)
        masks = [dict(offset=at, width=4, kind=kind, addend=addend) for at, kind, addend, _ in relocations]
        same = len(code) == len(target) and base.compare(code, target, masks)["relocation_qualified"]
        print("   ", name, hex(start), "size", len(code), "target", end - start, "equal" if same else "DIFFERENT")


def caller_from_iter(text, trigger):
    """Return the L1Map::from_iter body that the trigger calls, with its relocations."""
    import subprocess
    import tempfile
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        (folder / "probe.rs").write_text(text)
        subprocess.run(["rustc", "+1.95.0", *v.FLAGS, "probe.rs", "-o", "libp.rlib"],
                       cwd=folder, check=True, capture_output=True, text=True)
        objects = [base.Object(m) for m in base.members((folder / "libp.rlib").read_bytes())]
    funcs = dict()
    for obj in objects:
        for sym in obj.symbols:
            name = sym[0] if isinstance(sym, tuple) else sym
            res = obj.function(name)
            if res is not None:
                funcs[name] = res
    fi = [s for _, _, _, s in funcs[trigger][1] if "L1Map" in s and "from_iter" in s]
    return funcs[fi[0]]


for (trigger, start, end), (title, text) in [(c, t) for c in (("trigger_b", 0x3C6D620, 0x3C6D7A5), ("trigger_d", 0x3C6D940, 0x3C6DABB)) for t in CASES]:
    code, relocations = caller_from_iter(text, trigger)
    target = node.read(start, end - start)
    masks = [dict(offset=at, width=4, kind=kind, addend=addend) for at, kind, addend, _ in relocations]
    same = len(code) == len(target) and base.compare(code, target, masks)["relocation_qualified"]
    print("caller L1Map::from_iter", hex(start), "with", title, "| size", len(code), "target", len(target), "equal" if same else "DIFFERENT")
