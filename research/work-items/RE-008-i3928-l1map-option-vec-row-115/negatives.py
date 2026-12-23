#!/usr/bin/env python3
"""Negative row types for the 0x3c6dac0 / 0x3d99c40 rebuild, with the verify.py flags.

Each variant edits probe.rs once and reports, for both functions of this packet, its size and
whether it is relocation-qualified equal to #115.
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("dedup_verify", HERE / "verify.py")
v = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(v)
base = v.base

src = (HERE / "probe.rs").read_text()
def trig(key, value):
    return "pub fn trigger_e(s: Src<(%s, %s), 3>) -> L1Map<%s, %s> { L1Map::from_iter(s) }" % (key, value, key, value)


ROW = trig("Address", "(Option<Vec<[u64; 2]>>, [u64; 2])")
assert src.count(ROW) == 1
CASES = [
    ("unchanged probe.rs", src),
    ("value (Vec<[u64; 2]>, [u64; 2]) without the Option", src.replace(ROW, trig("Address", "(Vec<[u64; 2]>, [u64; 2])"))),
    ("value (VecDeque<[u64; 2]>, u64)", src.replace(ROW, trig("Address", "(std::collections::VecDeque<[u64; 2]>, u64)"))),
    ("value (Vec<[u64; 2]>, u64, u64)", src.replace(ROW, trig("Address", "(Vec<[u64; 2]>, u64, u64)"))),
    ("key u64 instead of Address", src.replace(ROW, trig("u64", "(Option<Vec<[u64; 2]>>, [u64; 2])"))),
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

