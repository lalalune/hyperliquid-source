#!/usr/bin/env python3
"""Print the target-side context of 0x4d99a50: vtable slot, its user, string operands.

Reads artifacts/node/115/hl-node only (repository-relative); nothing is executed.
"""
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
B = (ROOT / "artifacts/node/115/hl-node").read_bytes()
phoff, phsz, phnum = struct.unpack_from("<Q", B, 32)[0], *struct.unpack_from("<HH", B, 54)
LOADS = [struct.unpack_from("<IIQQQQQQ", B, phoff + i * phsz) for i in range(phnum)]
LOADS = [p for p in LOADS if p[0] == 1]


def read(va, n):
    for p in LOADS:
        if p[3] <= va < p[3] + p[5]:
            o = p[2] + va - p[3]
            return B[o:o + n]
    raise ValueError(hex(va))


def rela_to(target):
    out, pat, i = [], struct.pack("<Q", target), B.find(struct.pack("<Q", target))
    while i != -1:
        if i % 8 == 0 and i >= 16 and struct.unpack_from("<Q", B, i - 8)[0] == 8:
            out.append(struct.unpack_from("<Q", B, i - 16)[0])
        i = B.find(pat, i + 1)
    return out


slots = rela_to(0x4d99a50)
print("R_X86_64_RELATIVE slots holding 0x4d99a50:", [hex(s) for s in slots])
for s in slots:
    print("vtable", hex(s - 0x18), "= drop/size/align/fmt slot +0x18")
lea = read(0x4e0382d, 7)
disp = struct.unpack_from("<i", lea, 3)[0]
print("0x4e0382d:", lea.hex(), "-> lea r14,[rip+%#x] =" % disp, hex(0x4e0382d + 7 + disp))
for va, n in ((0x46e7c4, 1), (0x46e7c5, 2), (0x46e7c2, 2), (0x46e7bb, 2), (0x46e84d, 1)):
    print(hex(va), repr(read(va, n).decode()))
