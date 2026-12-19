#!/usr/bin/env python3
"""Negative results: compare named harness bodies with #115 functions they do not match.

nearmiss.py OBJDIR  prints, per pair, the #115 length, the body length and the bytes that differ outside relocation fields
"""
import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("census", HERE / "census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
base = census.base

PAIRS = [
    (0x4013a70, "deserialize_struct"),
    (0x40b3d90, "deserialize_struct"),
]


def main(objdir):
    """For each pair, the body with that name and the fewest differing bytes among lengths within 32 bytes of the target."""
    t = base.Target()
    funcs = [(fn, base.demangle([fn[0]])[0]) for p in base.objects(objdir, "p05_json") for fn in base.Obj(p).funcs]
    for a, want in PAIRS:
        target = t.read(a, t.fde[a] - a)
        best = None
        for fn, name in funcs:
            if want not in name or abs(len(fn[1]) - len(target)) > 32:
                continue
            masked = {o + i for o, *_ in fn[2] for i in range(4)}
            n = min(len(target), len(fn[1]))
            diff = sum(1 for i in range(n) if i not in masked and target[i] != fn[1][i]) + abs(len(target) - len(fn[1]))
            if best is None or diff < best[0]:
                best = (diff, len(fn[1]), name)
        if best:
            print(f"0x{a:x} target {len(target)} body {best[1]} differing-bytes {best[0]} {best[2][:110]}")
        else:
            print(f"0x{a:x} no body named {want}")


if __name__ == "__main__":
    main(sys.argv[1])
