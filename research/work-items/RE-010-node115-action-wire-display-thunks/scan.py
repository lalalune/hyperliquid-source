"""Find every function of the write!(f, ..., *self.0) argument-formatter shape in .text of node 115,
and every RIP-relative lea or direct call/jmp that takes the address of the two action-wire formatters."""
import re
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
TARGET = ROOT / "artifacts/node/115/hl-node"
SHAPE = re.compile(rb"\x48\x83\xec\x18\x48\x8b\x07\x48\x89\x44\x24\x08\x48\x8d\x05(....)\x48\x89\x44\x24\x10"
                   rb"\x48\x8b\x3e\x48\x8b\x76\x08\x48\x8d\x15(....)\x48\x8d\x4c\x24\x08\xff\x15(....)"
                   rb"\x48\x83\xc4\x18\xc3", re.S)
WANT = (0x4228d60, 0x4228de0)

elf = ELFFile(open(TARGET, "rb"))
text = elf.get_section_by_name(".text")
base, code = text["sh_addr"], text.data()
for m in SHAPE.finditer(code):
    va = base + m.start()
    fmt = va + 19 + struct.unpack("<i", m.group(1))[0]
    template = va + 38 + struct.unpack("<i", m.group(2))[0]
    got = va + 49 + struct.unpack("<i", m.group(3))[0]
    print("shape at %x: formatter %x, template %x, GOT slot %x" % (va, fmt, template, got))
for i in range(len(code) - 7):
    if code[i] in (0x48, 0x4c) and code[i + 1] == 0x8d and code[i + 2] & 0xc7 == 0x05:
        dest = base + i + 7 + struct.unpack_from("<i", code, i + 3)[0]
        if dest in WANT:
            print("lea at %x takes %x" % (base + i, dest))
    if code[i] in (0xe8, 0xe9) and i + 5 <= len(code):
        dest = base + i + 5 + struct.unpack_from("<i", code, i + 1)[0]
        if dest in WANT:
            print("call/jmp at %x reaches %x" % (base + i, dest))
for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
    if r["r_addend"] in WANT:
        print("data reference at %x to %x" % (r["r_offset"], r["r_addend"]))
