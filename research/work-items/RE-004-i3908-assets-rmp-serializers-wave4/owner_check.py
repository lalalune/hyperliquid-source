#!/usr/bin/env python3
"""Owner evidence for six wave-4 serializers: the field key each one loads, its rodata context, and the call
site in its caller. Static reads of the #115 file only. Run from the repo root: python3 research/work-items/RE-004-i3908-assets-rmp-serializers-wave4/owner_check.py"""
import hashlib, struct, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
b = (ROOT / "artifacts/node/115/hl-node").read_bytes()
print("sha256", hashlib.sha256(b).hexdigest())
S = sections(b)
def off(v):
    for s in S:
        if s["name"] != ".bss" and s["address"] and s["address"] <= v < s["address"] + s["size"]:
            return s["offset"] + v - s["address"]
md = Cs(CS_ARCH_X86, CS_MODE_64)
PAIRS = [(0x3d33cc0, 0x3d34a30), (0x3c13960, 0x3d34b50), (0x3c13960, 0x3d37710),
         (0x5a28380, 0x5aada00), (0x5a28380, 0x5aaf650), (0x5aefeb0, 0x5b69840)]
for caller, fn in PAIRS:
    o = off(fn)
    key = None
    for i in md.disasm(b[o:o + 0x40], fn):
        if i.mnemonic == "lea" and "rip" in i.op_str:
            d = i.address + i.size + struct.unpack_from("<i", b, off(i.address) + i.size - 4)[0]
            key = d
            break
    lens = [int(i.op_str.split(",")[1], 16) for i in md.disasm(b[o:o + 0x40], fn)
            if i.mnemonic == "mov" and i.op_str.split(",")[-1].strip().startswith("0x")]
    ko = off(key)
    ctx = b[ko - 96:ko + 64]
    site = None
    co = off(caller)
    for i in md.disasm(b[co:co + 0x6000], caller):
        if i.mnemonic == "call" and i.op_str == hex(fn):
            site = i.address
            break
    print("fn %#x key@%#x imm=%s caller %#x callsite %s" % (fn, key, lens[:2], caller, site and hex(site)))
    print("  rodata", ctx)
