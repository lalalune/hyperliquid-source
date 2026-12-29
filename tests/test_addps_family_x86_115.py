import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


# Float32 lanes dest [1,2,3,4], source [10,20,30,40] (little-endian).
PS_DEST = 0x4080000040400000400000003F800000
PS_SRC = 0x4220000041F0000041A0000041200000


class AddpsFamilyTests(unittest.TestCase):
    def machine(self, dest, src):
        m = x86_115.Machine(None)
        m.xmm[0] = dest
        m.xmm[1] = src
        return m

    def test_packed_single_arithmetic(self):
        # 0F 58/59/5C/5D/5E/5F plain: ADDPS/MULPS/SUBPS/MINPS/DIVPS/MAXPS.
        expected = {
            0x58: 0x423000004204000041B0000041300000,  # [11,22,33,44]
            0x59: 0x4320000042B400004220000041200000,  # [10,40,90,160]
            0x5C: 0xC2100000C1D80000C1900000C1100000,  # [-9,-18,-27,-36]
            0x5D: PS_DEST,                             # dest lanes win
            0x5E: 0x3DCCCCCD3DCCCCCD3DCCCCCD3DCCCCCD,  # 0.1 each lane
            0x5F: PS_SRC,                              # source lanes win
        }
        for opcode, want in expected.items():
            m = self.machine(PS_DEST, PS_SRC)
            m.step(dec([0x0F, opcode, 0xC1]))
            self.assertEqual(m.xmm[0], want, hex(opcode))

    def test_nan_quieting_and_min_max_source_wins(self):
        # A signaling NaN in the source is quieted (bit 22 set); MINPS and
        # MAXPS return the source lane for an unordered comparison.
        snan = 0x7F800001
        m = self.machine(PS_DEST, snan)
        m.step(dec([0x0F, 0x58, 0xC1]))  # addps xmm0, xmm1
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0x7FC00001)
        for opcode in (0x5D, 0x5F):
            m = self.machine(PS_DEST, snan)
            m.step(dec([0x0F, opcode, 0xC1]))
            self.assertEqual(m.xmm[0] & 0xFFFFFFFF, snan)

    def test_memory_source_and_prefixed_forms_refused(self):
        m = self.machine(PS_DEST, 0)
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.memory.put_bytes(x86_115.HEAP_BASE, PS_SRC.to_bytes(16, "little"))
        m.step(dec([0x0F, 0x58, 0x00]))  # addps xmm0, [rax]
        self.assertEqual(m.xmm[0], 0x423000004204000041B0000041300000)
        # 66/F3 forms are the PD/SS families, not the plain PS forms:
        # this branch must not claim them as packed single arithmetic.
        for raw in ([0x66, 0x0F, 0x5D, 0xC1], [0xF3, 0x0F, 0x58, 0xC1]):
            with self.assertRaises(x86_115.EvidenceError):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
