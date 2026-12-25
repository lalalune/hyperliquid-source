import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import node115_sub256_inplace_borrow as m


def _build_elf_with_non_alloc_sections():
    shstr = b"\x00.text\x00.shstrtab\x00.comment\x00.debug_info\x00"
    text_off = 0x100
    text_bytes = b"\x90" * 16
    shstr_off = 0x120
    comment_off = 0x160
    comment_bytes = b"NONALLOC_COMMENT"
    debug_off = 0x180
    debug_bytes = b"NONALLOC_DEBUG!!"
    shoff = 0x1C0
    ehdr = bytearray(64)
    ehdr[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<H", ehdr, 18, 62)
    struct.pack_into("<I", ehdr, 20, 1)
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<H", ehdr, 52, 64)
    struct.pack_into("<HHH", ehdr, 58, 64, 5, 2)
    sh0 = b"\x00" * 64
    sh1 = struct.pack("<IIQQQQIIQQ", 1, 1, 6, 0x1000, text_off, len(text_bytes), 0, 0, 16, 0)
    sh2 = struct.pack("<IIQQQQIIQQ", 7, 3, 0, 0x0, shstr_off, len(shstr), 0, 0, 1, 0)
    sh3 = struct.pack("<IIQQQQIIQQ", 17, 1, 0, 0x1000, comment_off, len(comment_bytes), 0, 0, 1, 0)
    sh4 = struct.pack("<IIQQQQIIQQ", 26, 1, 0, 0x5000, debug_off, len(debug_bytes), 0, 0, 1, 0)
    buf = bytearray(shoff)
    buf[0:64] = ehdr
    buf[text_off:text_off + len(text_bytes)] = text_bytes
    buf[shstr_off:shstr_off + len(shstr)] = shstr
    buf[comment_off:comment_off + len(comment_bytes)] = comment_bytes
    buf[debug_off:debug_off + len(debug_bytes)] = debug_bytes
    return bytes(buf) + sh0 + sh1 + sh2 + sh3 + sh4


class TestShfAllocFilter(unittest.TestCase):
    def test_ignores_non_alloc_sections_in_va_lookup(self):
        elf = _build_elf_with_non_alloc_sections()
        secs = m.sections(elf)
        res = m.read_va(elf, secs, 0x1000, 16)
        raw = next((x for x in res if isinstance(x, (bytes, bytearray))), res) if isinstance(res, tuple) else res
        self.assertEqual(bytes(raw), b"\x90" * 16)
        with self.assertRaises((ValueError, AssertionError, KeyError, RuntimeError)):
            m.read_va(elf, secs, 0x5000, 16)


if __name__ == "__main__":
    unittest.main()
