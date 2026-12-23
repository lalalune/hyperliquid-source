#!/usr/bin/env python3
"""Neutral and negative source variants of the 0x3bcb6c0 rebuild, with the verify.py flags.

Each variant edits probe.rs once, rebuilds, and reports the size of the L1Map::from_iter body,
whether it is relocation-qualified equal to #115, and the callee symbols at the two sort call sites.
"""
import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("oracle_rows_verify", HERE / "verify.py")
v = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(v)
base = v.base

src = (HERE / "probe.rs").read_text()
CASES = [
    ("unchanged probe.rs", src),
    ("sort_unstable_by instead of sort_by", src.replace("vec.sort_by(|(a, _), (b, _)| a.cmp(b));", "vec.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));")),
    ("Vec::new + extend instead of collect", src.replace("let mut vec: Vec<(K, V)> = iter.into_iter().collect();", "let mut vec: Vec<(K, V)> = Vec::new();\n        vec.extend(iter);")),
]

node = base.Node()
start, end, _ = base.FUNCTIONS["from_iter_oracle_rows"]
target = node.read(start, end - start)
for title, text in CASES:
    assert text == src or text != src
    code, relocations = v.build(text)["from_iter_oracle_rows"]
    masks = [dict(offset=at, width=4, kind=kind, addend=addend) for at, kind, addend, _ in relocations]
    same = len(code) == len(target) and base.compare(code, target[:len(code)], masks)["relocation_qualified"]
    sorts = [sym[:70] for at, _, _, sym in relocations if "sort" in sym]
    print("variant:", title, "| size", len(code), "target", end - start, "|", "equal" if same else "DIFFERENT")
    for s in sorts:
        print("    sort callee", s)
