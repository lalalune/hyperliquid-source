"""read() must refuse a non-positive size instead of slicing backwards.

va + size stays inside the section for size <= 0, so the range test
passed and data[off:off + size] silently returned b"" (size=-1 or 0;
a large negative wraps the slice stop and returns real bytes), so a
malformed length attested an empty body instead of refusing. tokio_waker_table.read already refuses this; the
other three vtable-census readers did not.
"""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import error_vtable
import shared_debug_vtables
import subtrait_groups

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
    return _elf([(".text", 1, 6, 0x1000, 0x100, 16, 0, 0)],
                [(0x100, b"\x90" * 16)])


class NonPositiveReadTests(unittest.TestCase):
    def test_non_positive_size_refused(self):
        elf = _image()
        for module in (subtrait_groups, shared_debug_vtables, error_vtable):
            with self.subTest(module=module.__name__):
                self.assertEqual(module.read(elf, 0x1000, 16), b"\x90" * 16)
                for size in (0, -1, -16):
                    with self.assertRaises(ValueError):
                        module.read(elf, 0x1008, size)


if __name__ == "__main__":
    unittest.main()
