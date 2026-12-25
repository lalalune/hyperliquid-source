#!/usr/bin/env python3
"""Negative and neutral layout variants of the stand-in error enum, rebuilt with the verify.py flags.

Each variant edits probe.rs once, rebuilds, and reports for every try_process instance its size and
whether it is relocation-qualified equal to #115 (same size and no difference outside relocations).
"""
import importlib.util
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("try_process_verify", HERE / "verify.py")
v = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(v)
base = v.base

src = (HERE / "probe.rs").read_text()
CASES = [
    ("unchanged probe.rs", src),
    ("E variant V40 Box<dyn Error> replaced by a unit variant", src.replace("    V40(Box<dyn std::error::Error + Send + Sync>),", "    V40,")),
    ("E variants V2..V39 without payloads", re.sub(r"    V([2-9]|[1-3][0-9])\((String|Box<\[u8\]>|Vec<u64>|\(String, String\))\),\n", lambda m: "    V%s,\n" % m.group(1), src)),
    ("E V0 payload [u128; 6] replaced by [u64; 12] (align 8)", src.replace("V0([u128; 6])", "V0([u64; 12])")),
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
