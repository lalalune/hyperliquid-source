import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import vault_withdraw_gate_115 as cpu

def dec(code):
    raw = bytes(code) + bytes(16)
    return cpu.decode(lambda va, n: raw[va:va + n], 0).op

class MandatoryOrderTests(unittest.TestCase):
    def test_f3_last_is_single(self):
        # f2 f3 ...: F3 is the mandatory prefix that wins (objdump-verified)
        self.assertEqual(dec([0xf2,0xf3,0x0f,0x10,0xc1]), "movss")
        self.assertEqual(dec([0xf2,0xf3,0x0f,0x58,0xc1]), "addss")
        self.assertEqual(dec([0xf2,0xf3,0x0f,0x51,0xc1]), "sqrtss")
        self.assertEqual(dec([0xf2,0xf3,0x0f,0x5a,0xc1]), "cvtss2sd")
    def test_f2_last_is_double(self):
        # f3 f2 ...: F2 wins
        self.assertEqual(dec([0xf3,0xf2,0x0f,0x10,0xc1]), "movsd")
        self.assertEqual(dec([0xf3,0xf2,0x0f,0x58,0xc1]), "addsd")
        self.assertEqual(dec([0xf3,0xf2,0x0f,0x51,0xc1]), "sqrtsd")
        self.assertEqual(dec([0xf3,0xf2,0x0f,0x5a,0xc1]), "cvtsd2ss")
    def test_cvtsi2ss_not_cvtsi2sd(self):
        # f2 f3 0f 2a c1 is cvtsi2ss (unmodelled here), not cvtsi2sd
        with self.assertRaises(cpu.EvidenceError):
            dec([0xf2,0xf3,0x0f,0x2a,0xc1])
    def test_plain_controls(self):
        self.assertEqual(dec([0xf2,0x0f,0x10,0xc1]), "movsd")
        self.assertEqual(dec([0xf3,0x0f,0x10,0xc1]), "movss")
        self.assertEqual(dec([0xf2,0x0f,0x58,0xc1]), "addsd")
        self.assertEqual(dec([0xf3,0x0f,0x58,0xc1]), "addss")
        self.assertEqual(dec([0xf2,0x0f,0x2a,0xc1]), "cvtsi2sd")

if __name__ == "__main__":
    unittest.main()
