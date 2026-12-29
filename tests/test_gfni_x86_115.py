import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


# Vectors generated on the host CPU with the GFNI intrinsics for these
# fixed inputs, not from this interpreter.
A = 0x0F1E2D3C4B5A69788796A5B4C3D2E1F0
B = 0x020357838B0100FF53CA1B637C776B02


class GfniTests(unittest.TestCase):
    def machine(self):
        m = x86_115.Machine(None)
        m.xmm[0] = A
        m.xmm[1] = B
        return m

    def test_mulb_and_affine(self):
        m = self.machine()
        m.step(dec([0x66, 0x0F, 0x38, 0xCF, 0xC1]))  # gf2p8mulb xmm0, xmm1
        self.assertEqual(m.xmm[0], 0x1E22906D095A00BDAC3E1554D28830FB)
        for imm, expected in ((0, 0x350F2A10350F2A10B0E8277FFBA36C34),
                              (1, 0x340E2B11340E2B11B1E9267EFAA26D35),
                              (0x53, 0x665C7943665C7943E3BB742CA8F03F67)):
            m = self.machine()
            m.step(dec([0x66, 0x0F, 0x3A, 0xCE, 0xC1, imm]))
            self.assertEqual(m.xmm[0], expected)

    def test_affineinv_and_memory(self):
        for imm, expected in ((0, 0xB9170025A51F218791321958F8F30B9A),
                              (1, 0xB8160124A41E208690331859F9F20A9B)):
            m = self.machine()
            m.step(dec([0x66, 0x0F, 0x3A, 0xCF, 0xC1, imm]))
            self.assertEqual(m.xmm[0], expected)
        m = self.machine()
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.memory.put_bytes(x86_115.HEAP_BASE, B.to_bytes(16, "little"))
        m.step(dec([0x66, 0x0F, 0x38, 0xCF, 0x00]))  # gf2p8mulb xmm0, [rax]
        self.assertEqual(m.xmm[0], 0x1E22906D095A00BDAC3E1554D28830FB)

    def test_wrong_prefix_refused(self):
        for raw in ([0x0F, 0x38, 0xCF, 0xC1],
                    [0xF2, 0x0F, 0x3A, 0xCE, 0xC1, 0x00],
                    [0xF3, 0x0F, 0x3A, 0xCF, 0xC1, 0x00]):
            with self.assertRaises(x86_115.EvidenceError):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
