import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import action_wire_usd_send_digest_115 as m


def _build_elf_with_rela(entries):
    shstr = b"\x00.rela.dyn\x00.shstrtab\x00"
    rela_bytes = b"".join(struct.pack("<QQq", off, info, add) for off, info, add in entries)
    rela_off = 0x100
    shstr_off = (rela_off + len(rela_bytes) + 15) & ~15
    shoff = (shstr_off + len(shstr) + 15) & ~15
    ehdr = bytearray(64)
    ehdr[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<H", ehdr, 18, 62)
    struct.pack_into("<I", ehdr, 20, 1)
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<H", ehdr, 52, 64)
    struct.pack_into("<HHH", ehdr, 58, 64, 3, 2)
    sh0 = b"\x00" * 64
    sh1 = struct.pack("<IIQQQQIIQQ", 1, 4, 2, 0x2000, rela_off, len(rela_bytes), 0, 0, 8, 24)
    sh2 = struct.pack("<IIQQQQIIQQ", 11, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)
    buf = bytearray(shoff)
    buf[0:64] = ehdr
    buf[rela_off:rela_off + len(rela_bytes)] = rela_bytes
    buf[shstr_off:shstr_off + len(shstr)] = shstr
    return bytes(buf) + sh0 + sh1 + sh2


class TestRelativeRelocationsValidation(unittest.TestCase):
    def test_valid_relative_relocation_parses(self):
        elf = _build_elf_with_rela([(0x3000, 8, 0x4000)])
        res = m._relocations(elf, m.sections(elf))
        self.assertEqual(res[0x3000], 0x4000)

    def test_rejects_nonzero_symbol_index_on_r_x86_64_relative(self):
        elf = _build_elf_with_rela([(0x3000, (1 << 32) | 8, 0x4000)])
        with self.assertRaises((ValueError, AssertionError)):
            m._relocations(elf, m.sections(elf))

    def test_rejects_duplicate_relative_relocation_slot(self):
        elf = _build_elf_with_rela([(0x3000, 8, 0x4000), (0x3000, 8, 0x5000)])
        with self.assertRaises((ValueError, AssertionError)):
            m._relocations(elf, m.sections(elf))


if __name__ == "__main__":
    unittest.main()
