import struct
import unittest
import node115_lockwait_caller_1site_bitmapdrain as m


def _build_elf_with_eh_frame(eh_bytes, eh_va=0x2000):
    shstr = b"\x00.eh_frame\x00.shstrtab\x00"
    eh_off = 0x100
    shstr_off = eh_off + len(eh_bytes)
    shoff = (shstr_off + len(shstr) + 7) & ~7
    pad = b"\x00" * (shoff - (shstr_off + len(shstr)))
    ehdr = bytearray(64)
    ehdr[0:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<Q", ehdr, 0x28, shoff)
    struct.pack_into("<HHH", ehdr, 0x3A, 64, 3, 2)
    sh0 = b"\x00" * 64
    sh1 = struct.pack("<IIQQQQIIQQ", 1, 1, 2, eh_va, eh_off, len(eh_bytes), 0, 0, 8, 0)
    sh2 = struct.pack("<IIQQQQIIQQ", 11, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)
    return bytes(ehdr).ljust(eh_off, b"\x00") + eh_bytes + shstr + pad + sh0 + sh1 + sh2


def _make_eh_with_personality(p_enc, p_payload, eh_va=0x2000, fde_target=0x4000, fde_rng=0x20):
    aug_data = bytes([p_enc]) + p_payload + bytes([0x1B])
    cie_body = (
        struct.pack("<I", 0)
        + bytes([1])
        + b"zPR\x00"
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


class TestDwEhPeEncSize(unittest.TestCase):
    def test_dw_eh_pe_fixed_width_sizes_match_lsb_spec(self):
        self.assertEqual(m.ENC_SIZE[0x00], 8)  # DW_EH_PE_absptr (x86-64)
        self.assertEqual(m.ENC_SIZE[0x02], 2)  # DW_EH_PE_udata2
        self.assertEqual(m.ENC_SIZE[0x03], 4)  # DW_EH_PE_udata4
        self.assertEqual(m.ENC_SIZE[0x04], 8)  # DW_EH_PE_udata8
        self.assertEqual(m.ENC_SIZE[0x0A], 2)  # DW_EH_PE_sdata2
        self.assertEqual(m.ENC_SIZE[0x0B], 4)  # DW_EH_PE_sdata4
        self.assertEqual(m.ENC_SIZE[0x0C], 8)  # DW_EH_PE_sdata8
        self.assertNotIn(0x01, m.ENC_SIZE)     # uleb128 is variable-length
        self.assertNotIn(0x09, m.ENC_SIZE)     # sleb128 is variable-length
        # Exact table: entry-by-entry checks let reserved formats
        # (0x05-0x08, 0x0D-0x0F) carry a fixed size, which a parser
        # consulting ENC_SIZE would then accept instead of raising.
        self.assertEqual(m.ENC_SIZE,
                         {0x00: 8, 0x02: 2, 0x03: 4, 0x04: 8,
                          0x0A: 2, 0x0B: 4, 0x0C: 8})

    def test_parse_eh_frame_handles_uleb128_and_sleb128_personality(self):
        for p_enc, payload in ((0x01, b"\x80\x80\x01"), (0x11, b"\x81\x01"), (0x09, b"\x80\x7f"), (0x19, b"\x7f")):
            eh = _make_eh_with_personality(p_enc, payload, fde_target=0x4000, fde_rng=0x20)
            elf = _build_elf_with_eh_frame(eh)
            self.assertEqual(m.parse_eh_frame(elf), [(0x4000, 0x4020)])

    def test_parse_eh_frame_rejects_reserved_personality_encoding(self):
        eh = _make_eh_with_personality(0x05, b"\x00" * 8)
        elf = _build_elf_with_eh_frame(eh)
        with self.assertRaises(ValueError):
            m.parse_eh_frame(elf)


if __name__ == "__main__":
    unittest.main()
