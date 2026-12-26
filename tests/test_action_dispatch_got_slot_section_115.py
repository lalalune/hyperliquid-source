#!/usr/bin/env python3
"""rel_by_addend is the GOT-slot table: RELATIVE slots outside .got excluded."""
import importlib.util
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "action_got", ROOT / "research/work-items/RE-010-i3924-action-dispatch-got-peer-placements/rebuild.py")
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def synthetic_elf():
    # Sections laid out in a flat blob; elf_sections() parses the header table.
    names = ["", ".text", ".rodata", ".rela.dyn", ".dynsym", ".dynstr",
             ".got", ".plt", ".rela.plt", ".shstrtab"]
    shstr = b""
    name_off = {}
    for n in names:
        name_off[n] = len(shstr)
        shstr += n.encode() + b"\0"
    dynstr = b"\0memcmp\0"
    callee = 0x12340
    rela = b"".join(struct.pack("<QQq", *e) for e in [
        (0x6000, 8, callee),        # GOT slot
        (0x5000, 8, callee),        # vtable slot naming the same callee
        (0x4000, 8, callee),        # .init_array slot naming the same callee
        (0x6008, (1 << 32) | 6, 0),  # GLOB_DAT memcmp
    ])
    dynsym = bytes(24) + struct.pack("<IBBHQQ", 1, 0x12, 0, 0, 0, 0)
    plt = bytes(16) + b"\xff\x25" + struct.pack("<i", 0x6010 - (0x7000 + 16 + 6)) + bytes(10)
    rela_plt = struct.pack("<QQq", 0x6010, (1 << 32) | 7, 0)
    bodies = {
        ".text": (0x10000, b"\xc3" * 16, 6, 1),
        ".rodata": (0x20000, bytes(64), 2, 1),
        ".rela.dyn": (0x3000, rela, 2, 4),
        ".dynsym": (0x3100, dynsym, 2, 11),
        ".dynstr": (0x3200, dynstr, 2, 3),
        ".got": (0x6000, bytes(0x100), 3, 1),
        ".plt": (0x7000, plt, 6, 1),
        ".rela.plt": (0x3300, rela_plt, 2, 4),
        ".shstrtab": (0, shstr, 0, 3),
    }
    blob = bytearray(0x1000)
    rows = [(0, 0, 0, 0, 0, 0)]
    for n in names[1:]:
        addr, data, flags, typ = bodies[n]
        off = len(blob)
        blob += data
        rows.append((name_off[n], typ, flags, addr, off, len(data)))
    shoff = len(blob)
    for name, typ, flags, addr, off, size in rows:
        blob += struct.pack("<IIQQQQIIQQ", name, typ, flags, addr, off, size, 0, 0, 8, 0)
    blob[0:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<Q", blob, 40, shoff)
    struct.pack_into("<HHH", blob, 58, 64, len(rows), len(rows) - 1)
    return bytes(blob), callee


class GotSlotSection(unittest.TestCase):
    def test_rel_by_addend_holds_only_got_slots(self):
        blob, callee = synthetic_elf()
        elf = MOD.parse_elf_tables(blob)
        self.assertEqual(elf["rel_by_addend"][callee], [0x6000])
        self.assertEqual(elf["glob_dat"]["memcmp"], [0x6008])
        self.assertEqual(elf["plt_by_sym"]["memcmp"], 0x7010)


if __name__ == "__main__":
    unittest.main()
