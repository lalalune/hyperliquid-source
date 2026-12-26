import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115
def decode(data): return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)

class VzeroTests(unittest.TestCase):
    """VZEROUPPER/VZEROALL (C5 F8/FC 77) were undecodable in the shared tool.

    Compilers emit VZEROUPPER before returns from AVX code, so an evidence
    path containing it halted the interpreter. This model carries only the
    low 128 bits of each vector register: VZEROUPPER (which zeroes bits
    255:128 and preserves the low 128) is therefore a no-op on modeled
    state, while VZEROALL zeroes the modeled registers too.
    """
    def run_vzero(self, data):
        m = x86_115.Machine(None)
        m.xmm = [0x0123456789ABCDEFFEDCBA9876543210 + i for i in range(16)]
        row = decode(data)
        self.assertEqual(row.size, 3)
        m.step(row)
        return m.xmm
    def test_vzeroupper_preserves_low128(self):
        before = [0x0123456789ABCDEFFEDCBA9876543210 + i for i in range(16)]
        self.assertEqual(self.run_vzero(bytes([0xC5, 0xF8, 0x77])), before)
    def test_vzeroall_zeroes(self):
        self.assertEqual(self.run_vzero(bytes([0xC5, 0xFC, 0x77])), [0] * 16)
    def test_other_vex_refused(self):
        # VMOVAPS xmm1, xmm2 (C5 F8 28 CA) stays undecodable: only the
        # VZERO forms are modeled, other VEX opcodes are not guessed at.
        with self.assertRaises(x86_115.EvidenceError):
            decode(bytes([0xC5, 0xF8, 0x28, 0xCA]))
    def test_reserved_fields_refused(self):
        # VEX.vvvv must be 1111b and pp must be 00; neither form below
        # is VZEROUPPER.
        with self.assertRaises(x86_115.EvidenceError):
            decode(bytes([0xC5, 0xF0, 0x77]))  # vvvv=1110b
        with self.assertRaises(x86_115.EvidenceError):
            decode(bytes([0xC5, 0xF9, 0x77]))  # pp=01
if __name__ == "__main__":
    unittest.main()
