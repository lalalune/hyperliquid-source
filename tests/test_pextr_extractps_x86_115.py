import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


# Bytes 0..15 little-endian in xmm0; dword lanes are
# 0x03020100, 0x07060504, 0x0B0A0908, 0x0F0E0D0C.
SRC = 0x0F0E0D0C0B0A09080706050403020100


class PextrExtractpsTests(unittest.TestCase):
    def machine(self):
        m = x86_115.Machine(None)
        m.xmm[0] = SRC
        m.regs[x86_115.RAX] = 0xFFFFFFFFFFFFFFFF
        return m

    def test_pextrb_pextrw_register_zero_extends(self):
        # 66 0F 3A 14/15 /r ib: byte imm8[3:0] / word imm8[2:0] of the
        # source into a 32-bit register, zero-extended.
        m = self.machine()
        m.step(dec([0x66, 0x0F, 0x3A, 0x14, 0xC0, 0x0E]))  # pextrb eax, xmm0, 14
        self.assertEqual(m.regs[x86_115.RAX], 14)
        m = self.machine()
        m.step(dec([0x66, 0x0F, 0x3A, 0x15, 0xC0, 0x05]))  # pextrw eax, xmm0, 5
        self.assertEqual(m.regs[x86_115.RAX], 0x0B0A)

    def test_pextrd_pextrq_extractps(self):
        # 66 0F 3A 16: dword lane imm8[1:0]; with REX.W a qword lane
        # imm8[0]. 66 0F 3A 17 EXTRACTPS is the dword form.
        m = self.machine()
        m.step(dec([0x66, 0x0F, 0x3A, 0x16, 0xC0, 0x02]))  # pextrd eax, xmm0, 2
        self.assertEqual(m.regs[x86_115.RAX], 0x0B0A0908)
        m = self.machine()
        m.step(dec([0x66, 0x48, 0x0F, 0x3A, 0x16, 0xC0, 0x01]))  # pextrq rax, xmm0, 1
        self.assertEqual(m.regs[x86_115.RAX], 0x0F0E0D0C0B0A0908)
        m = self.machine()
        m.step(dec([0x66, 0x0F, 0x3A, 0x17, 0xC0, 0x03]))  # extractps eax, xmm0, 3
        self.assertEqual(m.regs[x86_115.RAX], 0x0F0E0D0C)

    def test_memory_destination_widths_and_wrong_prefix_refused(self):
        # Memory destinations store only the extracted width: PEXTRB
        # one byte, PEXTRW two, EXTRACTPS four.
        for raw, want in (
                ([0x66, 0x0F, 0x3A, 0x14, 0x00, 0x0E], bytes([14, 0xAA, 0xAA, 0xAA])),
                ([0x66, 0x0F, 0x3A, 0x15, 0x00, 0x05], bytes([0x0A, 0x0B, 0xAA, 0xAA])),
                ([0x66, 0x0F, 0x3A, 0x17, 0x00, 0x01], bytes([4, 5, 6, 7]))):
            m = self.machine()
            m.regs[x86_115.RAX] = x86_115.HEAP_BASE
            m.memory.put_bytes(x86_115.HEAP_BASE, bytes([0xAA] * 8))
            m.step(dec(raw))
            self.assertEqual(m.memory.bytes_at(x86_115.HEAP_BASE, 4), want)
        for raw in ([0x0F, 0x3A, 0x14, 0xC0, 0x00],
                    [0xF2, 0x0F, 0x3A, 0x16, 0xC0, 0x00],
                    [0xF3, 0x0F, 0x3A, 0x17, 0xC0, 0x00]):
            with self.assertRaises(x86_115.EvidenceError):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
