#!/usr/bin/env python3
"""List every direct call or jump (E8/E9 rel32) in #115 .text that reaches the given addresses, with the enclosing FDE start."""
import bisect
import importlib.util
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("census", HERE / "census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)

t = census.base.Target()
va, off, size, _ = t.sec[".text"]
text = t.raw[off:off + size]
for arg in sys.argv[1:]:
    a = int(arg, 16)
    hits = []
    for m in re.finditer(rb"[\xe8\xe9]", text):
        i = m.start()
        if i + 5 <= len(text) and va + i + 5 + int.from_bytes(text[i + 1:i + 5], "little", signed=True) == a:
            j = bisect.bisect_right(t.starts, va + i) - 1
            if t.starts[j] <= va + i < t.fde[t.starts[j]]:
                hits.append(f"0x{va + i:x} in 0x{t.starts[j]:x}")
    print(f"0x{a:x}: {len(hits)} direct sites: " + ", ".join(hits))
