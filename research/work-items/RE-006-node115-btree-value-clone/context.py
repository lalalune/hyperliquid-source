#!/usr/bin/env python3
"""Print the target-side context of 0x51f6cc0: its direct callers and its out-of-line callee.

Reads artifacts/node/115/hl-node and research/byte-windows (repository-relative); nothing is executed.
"""
import glob, json, struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
B = (ROOT / "artifacts/node/115/hl-node").read_bytes()
phoff, phsz, phnum = struct.unpack_from("<Q", B, 32)[0], *struct.unpack_from("<HH", B, 54)
LOADS = [struct.unpack_from("<IIQQQQQQ", B, phoff + i * phsz) for i in range(phnum)]
TEXT = [p for p in LOADS if p[0] == 1 and p[1] & 1]
FN = 0x51f6cc0


def windows_at(va):
    out = []
    for f in sorted(glob.glob(str(ROOT / "research/byte-windows/*.json"))):
        for w in json.load(open(f)).get("windows", []):
            if w.get("target") == "node115" and w["start"] <= va < w["end"]:
                out.append((hex(w["start"]), hex(w["end"]), w["label"][:120]))
    return out


calls = []
for p in TEXT:
    seg = B[p[2]:p[2] + p[5]]
    i = seg.find(b"\xe8")
    while i != -1:
        va = p[3] + i
        if va + 5 + struct.unpack_from("<i", seg, i + 1)[0] == FN:
            calls.append(va)
        i = seg.find(b"\xe8", i + 1)
for va in calls:
    print("direct call to 0x51f6cc0 at", hex(va), "inside", windows_at(va))
print("callee 0x5b48650 registered as", windows_at(0x5b48650))
