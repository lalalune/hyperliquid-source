import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


# Float32 lanes dest [1,2,3,4], source [10,20,30,40];
# float64 lanes dest [1.5,2.5], source [10,20] (little-endian).
PS_DEST = 0x4080000040400000400000003F800000
PS_SRC = 0x4220000041F0000041A0000041200000
PD_DEST = 0x40040000000000003FF8000000000000
PD_SRC = 0x40340000000000004024000000000000


class HaddHsubAddsubTests(unittest.TestCase):
    def machine(self, dest, src):
        m = x86_115.Machine(None)
        m.xmm[0] = dest
        m.xmm[1] = src
        return m

    def test_haddps_hsubps(self):
        # F2 0F 7C/7D: [d0+d1, d2+d3, s0+s1, s2+s3] / minus form.
        m = self.machine(PS_DEST, PS_SRC)
        m.step(dec([0xF2, 0x0F, 0x7C, 0xC1]))  # haddps xmm0, xmm1
        self.assertEqual(m.xmm[0], 0x428C000041F0000040E0000040400000)
        m = self.machine(PS_DEST, PS_SRC)
        m.step(dec([0xF2, 0x0F, 0x7D, 0xC1]))  # hsubps xmm0, xmm1
        self.assertEqual(m.xmm[0], 0xC1200000C1200000BF800000BF800000)

    def test_haddpd_hsubpd(self):
        # 66 0F 7C/7D: [d0+d1, s0+s1] / [d0-d1, s0-s1].
        m = self.machine(PD_DEST, PD_SRC)
        m.step(dec([0x66, 0x0F, 0x7C, 0xC1]))  # haddpd xmm0, xmm1
        self.assertEqual(m.xmm[0], 0x403E0000000000004010000000000000)
        m = self.machine(PD_DEST, PD_SRC)
        m.step(dec([0x66, 0x0F, 0x7D, 0xC1]))  # hsubpd xmm0, xmm1
        self.assertEqual(m.xmm[0], 0xC024000000000000BFF0000000000000)

    def test_addsubps_addsubpd(self):
        # F2/66 0F D0: even lanes subtract, odd lanes add.
        m = self.machine(PS_DEST, PS_SRC)
        m.step(dec([0xF2, 0x0F, 0xD0, 0xC1]))  # addsubps xmm0, xmm1
        self.assertEqual(m.xmm[0], 0x42300000C1D8000041B00000C1100000)
        m = self.machine(PD_DEST, PD_SRC)
        m.step(dec([0x66, 0x0F, 0xD0, 0xC1]))  # addsubpd xmm0, xmm1
        self.assertEqual(m.xmm[0], 0x4036800000000000C021000000000000)

    def test_memory_source_and_wrong_prefix_refused(self):
        m = self.machine(PS_DEST, 0)
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.memory.put_bytes(x86_115.HEAP_BASE, PS_SRC.to_bytes(16, "little"))
        m.step(dec([0xF2, 0x0F, 0x7C, 0x00]))  # haddps xmm0, [rax]
        self.assertEqual(m.xmm[0], 0x428C000041F0000040E0000040400000)
        for raw in ([0x0F, 0x7C, 0xC1], [0xF3, 0x0F, 0x7C, 0xC1],
                    [0x0F, 0xD0, 0xC1], [0xF3, 0x0F, 0xD0, 0xC1]):
            with self.assertRaises(x86_115.EvidenceError):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
