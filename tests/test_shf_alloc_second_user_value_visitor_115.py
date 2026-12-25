import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import second_user_value_visitor_115 as m


def _build_elf_with_non_alloc_sections():
    shstr = b"\x00.text\x00.shstrtab\x00.comment\x00"
    text_off = 0x100
    text_bytes = b"\x90" * 16
    shstr_off = 0x110
    comment_off = 0x140
    comment_bytes = b"NONALLOC_COMMENT"
    shoff = 0x180
    ehdr = bytearray(64)
    ehdr[0:6] = b"\x7fELF\x02\x01"
    ehdr[6] = 1
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<HHH", ehdr, 58, 64, 4, 2)
    sh0 = b"\x00" * 64
    sh1 = struct.pack("<IIQQQQIIQQ", 1, 1, 6, 0x1000, text_off, len(text_bytes), 0, 0, 16, 0)
    sh2 = struct.pack("<IIQQQQIIQQ", 7, 3, 0, 0x0, shstr_off, len(shstr), 0, 0, 1, 0)
    sh3 = struct.pack("<IIQQQQIIQQ", 17, 1, 0, 0x1000, comment_off, len(comment_bytes), 0, 0, 1, 0)
    buf = bytearray(shoff)
    buf[0:64] = ehdr
    buf[text_off:text_off + len(text_bytes)] = text_bytes
    buf[shstr_off:shstr_off + len(shstr)] = shstr
    buf[comment_off:comment_off + len(comment_bytes)] = comment_bytes
    return bytes(buf) + sh0 + sh1 + sh2 + sh3


class TestShfAllocFilter(unittest.TestCase):
    def test_ignores_non_alloc_sections_for_va_lookup(self):
        elf = _build_elf_with_non_alloc_sections()
        # VA 0x0 must NOT resolve to non-SHF_ALLOC .shstrtab (sh_addr=0, flags=0)
        with self.assertRaises((ValueError, KeyError)):
            m.read_va(elf, 0x0, 4)
        # VA 0x1000 must resolve cleanly to SHF_ALLOC .text, ignoring non-SHF_ALLOC .comment
        res = m.read_va(elf, 0x1000, 4)
        payload = res[1] if isinstance(res, tuple) else res
        self.assertEqual(payload, b"\x90" * 4)


if __name__ == "__main__":
    unittest.main()
