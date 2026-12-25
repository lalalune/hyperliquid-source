import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18 as m


def _build_elf_with_eh_frame(eh_bytes, eh_va=0x2000):
    shstr = b"\x00.eh_frame\x00.shstrtab\x00"
    eh_off = 0x100
    shstr_off = (eh_off + len(eh_bytes) + 15) & ~15
    shoff = (shstr_off + len(shstr) + 15) & ~15
    ehdr = bytearray(64)
    ehdr[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<Q", ehdr, 0x28, shoff)
    struct.pack_into("<HHH", ehdr, 0x3A, 64, 3, 2)
    sh0 = b"\x00" * 64
    sh1 = struct.pack("<IIQQQQIIQQ", 1, 1, 2, eh_va, eh_off, len(eh_bytes), 0, 0, 8, 0)
    sh2 = struct.pack("<IIQQQQIIQQ", 11, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)
    buf = bytearray(shoff)
    buf[0:64] = ehdr
    buf[eh_off:eh_off + len(eh_bytes)] = eh_bytes
    buf[shstr_off:shstr_off + len(shstr)] = shstr
    return bytes(buf) + sh0 + sh1 + sh2


class TestEhFrame64BitExtendedLength(unittest.TestCase):
    def test_parses_64bit_extended_length_cie_and_fde_records(self):
        eh_va = 0x2000
        cie_body = struct.pack("<I", 0) + bytes([1]) + b"zR\x00" + bytes([1, 0x78, 16, 1, 0x1B, 0])
        cie = struct.pack("<IQ", 0xFFFFFFFF, len(cie_body)) + cie_body
        fde1_off = len(cie)
        cie_ptr1 = fde1_off + 12
        field_va1 = eh_va + fde1_off + 16
        fde1_body = struct.pack("<IiI", cie_ptr1, 0x4000 - field_va1, 0x30) + bytes([0, 0, 0, 0])
        fde1 = struct.pack("<IQ", 0xFFFFFFFF, len(fde1_body)) + fde1_body
        fde2_off = len(cie) + len(fde1)
        cie_ptr2 = fde2_off + 4
        field_va2 = eh_va + fde2_off + 8
        fde2_body = struct.pack("<IiI", cie_ptr2, 0x5000 - field_va2, 0x40) + bytes([0, 0, 0, 0])
        fde2 = struct.pack("<I", len(fde2_body)) + fde2_body
        eh = cie + fde1 + fde2 + struct.pack("<I", 0)
        elf = _build_elf_with_eh_frame(eh, eh_va=eh_va)
        self.assertEqual(m.parse_eh_frame(elf), [(0x4000, 0x4030), (0x5000, 0x5040)])

    def test_rejects_truncated_64bit_extended_length(self):
        eh = struct.pack("<I", 0xFFFFFFFF) + b"\x00\x00"
        elf = _build_elf_with_eh_frame(eh)
        with self.assertRaises(ValueError):
            m.parse_eh_frame(elf)


if __name__ == "__main__":
    unittest.main()
