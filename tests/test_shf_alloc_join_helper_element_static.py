import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import join_helper_element_static as m


def _build_elf_with_non_alloc():
    shstr = b"\x00.text\x00.shstrtab\x00.comment\x00"
    text_off, shstr_off, comment_off, shoff = 0x100, 0x110, 0x140, 0x180
    ehdr = bytearray(64)
    ehdr[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<HHH", ehdr, 58, 64, 4, 2)
    sh0 = b"\x00" * 64
    sh1 = struct.pack("<IIQQQQIIQQ", 1, 1, 6, 0x1000, text_off, 16, 0, 0, 16, 0)
    sh2 = struct.pack("<IIQQQQIIQQ", 7, 3, 0, 0x0, shstr_off, len(shstr), 0, 0, 1, 0)
    sh3 = struct.pack("<IIQQQQIIQQ", 17, 1, 0, 0x1000, comment_off, 16, 0, 0, 1, 0)
    buf = bytearray(shoff)
    buf[0:64] = ehdr
    buf[text_off:text_off + 16] = b"\x90" * 16
    buf[shstr_off:shstr_off + len(shstr)] = shstr
    buf[comment_off:comment_off + 16] = b"NONALLOC_COMMENT"
    return bytes(buf) + sh0 + sh1 + sh2 + sh3


class TestShfAllocSectionBytes(unittest.TestCase):
    def test_ignores_non_alloc_sections(self):
        elf = _build_elf_with_non_alloc()
        secs = m.sections(elf)
        with self.assertRaises((AssertionError, ValueError)):
            m._section_bytes(elf, secs, 0x0, 0x4)
        self.assertEqual(m._section_bytes(elf, secs, 0x1000, 0x1004), b"\x90" * 4)


if __name__ == "__main__":
    unittest.main()
