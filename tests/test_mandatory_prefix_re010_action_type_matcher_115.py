import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re010_action_type_matcher_115 as mod

class Img:
    def __init__(self, code): self.data = bytes(code).ljust(16, b"\x90")
    def read(self, va, n): return self.data[va:va+n]

def op(code): return mod.decode(Img(code), 0).op

class MandatoryPrefixTests(unittest.TestCase):
    def test_f3_66_pmovmskb_refused(self):
        # f3 66 0f d7 c1 / 66 f3 0f d7 c1: F3 is the mandatory prefix
        # that wins over 66, and F3 0f d7 is not pmovmskb (#UD)
        for code in ([0xf3,0x66,0x0f,0xd7,0xc1], [0x66,0xf3,0x0f,0xd7,0xc1]):
            with self.assertRaises(mod.Fault):
                op(code)
    def test_f3_66_movd_refused(self):
        for code in ([0xf3,0x66,0x0f,0x6e,0xc1], [0x66,0xf3,0x0f,0x6e,0xc1]):
            with self.assertRaises(mod.Fault):
                op(code)
    def test_f3_66_pcmpeqb_pand_refused(self):
        for code in ([0x66,0xf3,0x0f,0x74,0xc1], [0xf3,0x66,0x0f,0xdb,0xc1]):
            with self.assertRaises(mod.Fault):
                op(code)
    def test_plain_66_controls(self):
        self.assertEqual(op([0x66,0x0f,0xd7,0xc1]), "pmovmskb")
        self.assertEqual(op([0x66,0x0f,0x6e,0xc1]), "movd")
        self.assertEqual(op([0x66,0x0f,0x74,0xc1]), "pcmpeqb")
    def test_f3_movq_wins_control(self):
        # 66 f3 0f 7e c1 is movq xmm0, xmm1 (F3 wins), both orders
        self.assertEqual(op([0x66,0xf3,0x0f,0x7e,0xc1]), "movq")
        self.assertEqual(op([0xf3,0x66,0x0f,0x7e,0xc1]), "movq")
        self.assertEqual(op([0xf3,0x0f,0x7e,0xc1]), "movq")

if __name__ == "__main__":
    unittest.main()
