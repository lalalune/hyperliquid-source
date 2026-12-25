import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import node115_lockwait_caller_1site_bitmapdrain as m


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


def _make_eh_with_fde_enc(fde_enc, eh_va=0x2000, fde_target=0x4000, fde_rng=0x20):
    aug_data = bytes([fde_enc])
    cie_body = (
        struct.pack("<I", 0)
        + bytes([1])
        + b"zR\x00"
        + bytes([1, 0x78, 16, len(aug_data)])
        + aug_data
    )
    cie = struct.pack("<I", len(cie_body)) + cie_body
    fde_off = len(cie)
    cie_id = fde_off + 4
    field_va = eh_va + fde_off + 8
    fde_body = struct.pack("<IiI", cie_id, fde_target - field_va, fde_rng) + bytes([0])
    fde = struct.pack("<I", len(fde_body)) + fde_body
    return cie + fde + struct.pack("<I", 0)


class TestEhFrameFdeIndirect(unittest.TestCase):
    def test_direct_pcrel_sdata4_0x1b_parses(self):
        elf = _build_elf_with_eh_frame(_make_eh_with_fde_enc(0x1B))
        self.assertEqual(m.parse_eh_frame(elf), [(0x4000, 0x4020)])

    def test_rejects_indirect_fde_encoding_0x9b(self):
        elf = _build_elf_with_eh_frame(_make_eh_with_fde_enc(0x9B))
        with self.assertRaises(ValueError):
            m.parse_eh_frame(elf)


if __name__ == "__main__":
    unittest.main()
