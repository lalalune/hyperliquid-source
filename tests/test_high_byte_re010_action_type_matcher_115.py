import pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re010_action_type_matcher_115 as mod
class Img:
    def __init__(self, code): self.code = bytes(code)
    def read(self, va, n): return (self.code + bytes(n))[:n]
def dec(code): return mod.decode(Img(code), 0x400000)
class T(unittest.TestCase):
    def test_group1_byte_high_byte_refused(self):
        for code in ([0x80,0xc4,0x01],[0x80,0xcc,0x01],[0x80,0xe4,0x01],[0x80,0xfc,0x01]):
            with self.assertRaises(mod.Fault): dec(code)
    def test_movzx8_high_byte_refused(self):
        with self.assertRaises(mod.Fault): dec([0x0f,0xb6,0xc4])
    def test_rex_and_low_controls(self):
        dec([0x40,0x80,0xc4,0x01]); dec([0x80,0xc0,0x01])
        dec([0x40,0x0f,0xb6,0xc4]); dec([0x0f,0xb6,0xc0]); dec([0x0f,0xb7,0xc4])

if __name__ == "__main__": unittest.main()
