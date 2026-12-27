import pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_fmt_template_115 as mod
def dec(code): return mod.Decoder(bytes(code), 0).decode(0)
class T(unittest.TestCase):
    def test_rexw_movq_operand_size(self):
        self.assertEqual(dec([0x66,0x48,0x0f,0x6e,0xc0])[2][1][2], 8)
        self.assertEqual(dec([0x66,0x48,0x0f,0x7e,0xc0])[2][0][2], 8)
    def test_plain_movd_control(self):
        self.assertEqual(dec([0x66,0x0f,0x6e,0xc0])[2][1][2], 4)
        self.assertEqual(dec([0x66,0x0f,0x7e,0xc0])[2][0][2], 4)
    def test_i_movd_width(self):
        m = object.__new__(mod.Machine); m.xmm = [0] * 16
        m.rd = lambda o: 0x1122334455667788
        m.i_movd([("x", 0), ("r", 0, 8)])
        self.assertEqual(m.xmm[0], 0x1122334455667788)
        m.i_movd([("x", 0), ("r", 0, 4)])
        self.assertEqual(m.xmm[0], 0x55667788)

if __name__ == "__main__": unittest.main()
