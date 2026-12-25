import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import elf_index as m


def _build_elf_with_shn_xindex():
    shstr = b"\x00.text\x00.shstrtab\x00"
    text_off = 0x100
    text_bytes = b"\x90" * 16
    shstr_off = 0x120
    shoff = 0x160
    ehdr = bytearray(64)
    ehdr[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<H", ehdr, 18, 62)
    struct.pack_into("<I", ehdr, 20, 1)
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<H", ehdr, 52, 64)
    struct.pack_into("<HHH", ehdr, 58, 64, 0, 0xFFFF)
    sh0 = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 3, 2, 0, 0, 0)
    sh1 = struct.pack("<IIQQQQIIQQ", 1, 1, 6, 0x1000, text_off, len(text_bytes), 0, 0, 16, 0)
    sh2 = struct.pack("<IIQQQQIIQQ", 7, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)
    buf = bytearray(shoff)
    buf[0:64] = ehdr
    buf[text_off:text_off + len(text_bytes)] = text_bytes
    buf[shstr_off:shstr_off + len(shstr)] = shstr
    return bytes(buf) + sh0 + sh1 + sh2


class TestElf64ShnXindex(unittest.TestCase):
    def test_resolves_extended_shnum_and_shstrndx_from_shdr0(self):
        elf = _build_elf_with_shn_xindex()
        res = m.sections(elf)
        if isinstance(res, dict):
            names = set(res.keys())
        else:
            names = {s["name"] if isinstance(s, dict) else s[0] for s in res}
        self.assertIn(".text", names)
        self.assertIn(".shstrtab", names)


if __name__ == "__main__":
    unittest.main()
