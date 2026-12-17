#!/usr/bin/env python3
"""Print the file:line:col of core::panic::Location records in node 115, resolving the file
pointer through its .rela.dyn R_X86_64_RELATIVE entry (Refs 3922). MIT.
Usage: panic_locations.py VA [VA ...]"""
import struct, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402

data = (ROOT / "artifacts" / "node" / "115" / "hl-node").read_bytes()
secs = sections(data)


def at(va, n):
    for s in secs:
        if s["address"] and s["address"] <= va < s["address"] + s["size"]:
            off = s["offset"] + va - s["address"]
            return data[off:off + n]
    raise KeyError(hex(va))


rela = next(s for s in secs if s["name"] == ".rela.dyn")
want = set(int(a, 16) for a in sys.argv[1:])
rel = {}
for i in range(rela["offset"], rela["offset"] + rela["size"], 24):
    r_off, info, addend = struct.unpack("<QQq", data[i:i + 24])
    if r_off in want and info & 0xFFFFFFFF == 8:
        rel[r_off] = addend
for va in sorted(want):
    _, ln, line, col = struct.unpack("<QQII", at(va, 24))
    print("%s -> %s:%d:%d" % (hex(va), at(rel[va], ln).decode(), line, col))
