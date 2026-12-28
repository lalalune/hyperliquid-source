"""relocations() must refuse a duplicate slot instead of last-wins.

Each vtable-census reader folded records into a dict keyed by slot,
so a second record for the same slot silently replaced the first and
cell()/slot_records pinned whichever target came second.
"""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import error_vtable
import shared_debug_vtables
import subtrait_groups
import tokio_waker_table

def _elf(sections, blobs):
    """sections: (name, type, flags, addr, offset, size, link, entsize)."""
    shstr = b"\x00"
    name_off = {}
    for name, *_ in [*sections, (".shstrtab",)]:
        name_off[name] = len(shstr)
        shstr += name.encode() + b"\x00"
    shstr_off = 0x300
    shoff = 0x400
    rows = [(0, 0, 0, 0, 0, 0, 0, 0)]
    for name, typ, flags, addr, off, size, link, entsize in sections:
        rows.append((name_off[name], typ, flags, addr, off, size, link, entsize))
    rows.append((name_off[".shstrtab"], 3, 0, 0, shstr_off, len(shstr), 0, 0))
    ehdr = bytearray(64)
    ehdr[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<H", ehdr, 18, 62)
    struct.pack_into("<H", ehdr, 52, 64)
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<HHH", ehdr, 58, 64, len(rows), len(rows) - 1)
    buf = bytearray(shoff)
    buf[0:64] = ehdr
    for off, blob in blobs:
        buf[off:off + len(blob)] = blob
    buf[shstr_off:shstr_off + len(shstr)] = shstr
    for name, typ, flags, addr, off, size, link, entsize in rows:
        buf += struct.pack("<IIQQQQIIQQ", name, typ, flags, addr, off, size,
                           link, 0, 8, entsize)
    return bytes(buf)


def _record(slot, addend):
    return struct.pack("<QQq", slot, 8, addend)  # R_X86_64_RELATIVE


def _image(dyn, plt=b""):
    # Section order: null, .rela.dyn, .rela.plt, .dynsym, .shstrtab.
    # .rela.dyn links to .dynsym, which links to .shstrtab (index 4),
    # as error_vtable.relocations walks those links.
    return _elf(
        [(".rela.dyn", 4, 2, 0x5000, 0x100, len(dyn), 3, 24),
         (".rela.plt", 4, 2, 0x5100, 0x180, len(plt), 3, 24),
         (".dynsym", 11, 2, 0x5200, 0x200, 24, 4, 24)],
        [(0x100, dyn), (0x180, plt)])


class DuplicateRelocationSlotTests(unittest.TestCase):
    def test_duplicate_slot_refused(self):
        dup = _image(_record(0x3000, 0x1111) + _record(0x3000, 0x2222))
        for module in (subtrait_groups, shared_debug_vtables,
                       tokio_waker_table, error_vtable):
            with self.subTest(module=module.__name__):
                with self.assertRaises(ValueError):
                    module.relocations(dup)

    def test_duplicate_across_tables_refused(self):
        dup = _image(_record(0x3000, 0x1111), _record(0x3000, 0x2222))
        for module in (shared_debug_vtables, tokio_waker_table,
                       error_vtable):
            with self.subTest(module=module.__name__):
                with self.assertRaises(ValueError):
                    module.relocations(dup)

    def test_single_record_still_reads(self):
        elf = _image(_record(0x3000, 0x1111))
        self.assertEqual(subtrait_groups.relocations(elf)[0x3000]["addend"],
                         0x1111)
        for module in (shared_debug_vtables, tokio_waker_table):
            self.assertEqual(
                module.relocations(elf)["map"][0x3000]["addend"], 0x1111)
        self.assertEqual(
            error_vtable.relocations(elf)["map"][0x3000]["addend"], 0x1111)


if __name__ == "__main__":
    unittest.main()
