#!/usr/bin/env python3
"""Static attribution scan for the margin-table windows (no execution of the node).

Lists every direct `call rel32` (e8) site in node #115 .text that targets the two
compared windows and their caller, the margin-table range 0x3cd80d0, and decodes
the core::panic::Location that the range's lookup at 0x37c0890 passes to its
unwrap failure. Run from the repository root.
"""
import struct
from pathlib import Path

TARGET = Path("artifacts/node/115/hl-node")
blob = TARGET.read_bytes()
shoff, = struct.unpack_from("<Q", blob, 0x28)
count, = struct.unpack_from("<H", blob, 0x3C)
strndx, = struct.unpack_from("<H", blob, 0x3E)
rows = [struct.unpack_from("<IIQQQQIIQQ", blob, shoff + i * 64) for i in range(count)]
names = rows[strndx]
def name(row):
    start = names[4] + row[0]
    return blob[start:blob.index(b"\0", start)].decode()
secs = {name(r): r for r in rows}
text = secs[".text"]
data = blob[text[4]:text[4] + text[5]]


def callers(va):
    hits = []
    pos = data.find(b"\xe8")
    while pos != -1 and pos + 5 <= len(data):
        rel, = struct.unpack_from("<i", data, pos + 1)
        if text[3] + pos + 5 + rel == va:
            hits.append(text[3] + pos)
        pos = data.find(b"\xe8", pos + 1)
    return hits


def section_of(va):
    return next(r for r in rows if r[3] and r[3] <= va < r[3] + r[5] and r[1] != 8)


def location(va):
    rela = secs[".rela.dyn"]
    addend = None
    for pos in range(rela[4], rela[4] + rela[5], 24):
        off, info, add = struct.unpack_from("<QQq", blob, pos)
        if off == va and info & 0xFFFFFFFF == 8:
            addend = add
    sec = section_of(va)
    length, line, col = struct.unpack_from("<QII", blob, sec[4] + va - sec[3] + 8)
    ro = section_of(addend)
    start = ro[4] + addend - ro[3]
    return blob[start:start + length].decode(), line, col


for va in (0x4550EE0, 0x45510D0, 0x3CD80D0):
    sites = callers(va)
    print(f"direct e8 callers of {va:#x}: {len(sites)} {[hex(s) for s in sites]}")
lea = 0x37C0A62
disp, = struct.unpack_from("<i", data, lea - text[3] + 3)
loc = lea + 7 + disp
print(f"lea at {lea:#x} selects Location {loc:#x} = {location(loc)}")
