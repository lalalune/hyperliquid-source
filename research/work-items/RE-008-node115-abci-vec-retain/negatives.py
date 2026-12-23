#!/usr/bin/env python3
"""Negative controls: probe.rs without the unwinding variant, and without the other users of drop_in_place::<E>.

Rebuilds with the packet flags and compares Vec::retain with #115 0x3d98540 (280 B).
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("abci_retain_verify", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

BOX = "    V3(Box<dyn Fn()>),"
USERS = ("#[inline(never)]\npub fn drop_one(e: E) {\n    drop(e);\n}\n\n"
         "#[inline(never)]\npub fn drop_vec(v: Vec<E>) {\n    drop(v);\n}\n")
CASES = [
    ("V3 as (Vec<[u8; 4]>, String): drop cannot unwind", BOX, "    V3(Vec<[u8; 4]>, String),"),
    ("without drop_one and drop_vec", USERS, ""),
]


def main():
    source = (HERE / "probe.rs").read_text()
    name = "vec_retain_row148"
    start, end, _ = v.base.FUNCTIONS[name]
    for label, old, new in CASES:
        v.require(source.count(old) == 1, f"text for {label}")
        code, relocations = v.build(source.replace(old, new))[name]
        calls = sorted(set(s.split("17h")[0][-48:] for _, _, _, s in relocations))
        same = len(code) == end - start
        print(f"{label}: built {len(code)} B vs {end - start} B; relocation symbols {calls}")
        v.require(not same or len(relocations) != 5, f"{label} must differ")
        print(f"{label}: rejected")


if __name__ == "__main__":
    main()
