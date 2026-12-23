"""locations.py: file, line and column of the panic and report Location records the node 115 deposit core passes.

Each address is the RIP-relative lea operand before a call in [0x44ae810, 0x44af2e1). The file pointer is
the addend of its R_X86_64_RELATIVE entry in .rela.dyn. Run from the repository root.
"""
import struct
from elftools.elf.elffile import ELFFile

PATH = "artifacts/node/115/hl-node"
SITES = [0x646EBD8, 0x646AA60, 0x648C1A0, 0x648C188, 0x648BA38, 0x648BA50, 0x648B9C0, 0x64935B0, 0x64935E0, 0x6493598]

raw = open(PATH, "rb").read()
with open(PATH, "rb") as f:
    elf = ELFFile(f)
    secs = [(s["sh_addr"], s["sh_offset"], s["sh_size"]) for s in elf.iter_sections() if s["sh_addr"]]
    rela = elf.get_section_by_name(".rela.dyn")
    o, n = rela["sh_offset"], rela["sh_size"]


def off(a):
    return next(o + a - ad for ad, o, sz in secs if ad <= a < ad + sz)


rel = {}
for q in range(o, o + n, 24):
    a, i, d = struct.unpack_from("<QQq", raw, q)
    if i & 0xFFFFFFFF == 8:
        rel[a] = d
for loc in SITES:
    ln = struct.unpack_from("<Q", raw, off(loc + 8))[0]
    line, col = struct.unpack_from("<II", raw, off(loc + 16))
    print("%x %s:%d:%d" % (loc, raw[off(rel[loc]):off(rel[loc]) + ln].decode(), line, col))
