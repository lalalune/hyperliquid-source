"""read() must not pin file bytes through an SHT_NOBITS section.

.bss occupies no file bytes; its sh_offset names unrelated file data.
The three vtable-census readers filtered on SHF_ALLOC only, so a read
inside .bss returned whatever file bytes sat at that offset instead
of refusing a VA the loaded image holds as zero-fill.
"""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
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


def _image():
    # .bss (NOBITS, alloc) VA 0x2000 reuses .text's file offset, the
    # usual .bss layout: offset points past the file-backed data.
    return _elf(
        [(".text", 1, 6, 0x1000, 0x100, 16, 0, 0),
         (".bss", 8, 3, 0x2000, 0x100, 16, 0, 0),
],
        [(0x100, b"\x90" * 16)])


class NobitsReadTests(unittest.TestCase):
    def test_nobits_va_is_not_file_backed(self):
        elf = _image()
        for module in (subtrait_groups, shared_debug_vtables,
                       tokio_waker_table):
            with self.subTest(module=module.__name__):
                self.assertEqual(module.read(elf, 0x1000, 16), b"\x90" * 16)
                with self.assertRaises(ValueError):
                    module.read(elf, 0x2000, 16)


if __name__ == "__main__":
    unittest.main()
