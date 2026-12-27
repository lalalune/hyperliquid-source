import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re007_margin_mode_codec_115 as mod
class Img:
    def __init__(self, code):
        self.code = bytes(code) + bytes(16); self.cache = {}
    def read(self, va, n): return self.code[va - 0x400000:va - 0x400000 + n]
class T(unittest.TestCase):
    def test_lea_register_refused(self):
        for code in ([0x8d, 0xc0], [0x48, 0x8d, 0xc0], [0x48, 0x8d, 0xff]):
            with self.assertRaises(mod.Reject):
                mod.decode(Img(code), 0x400000)
    def test_lea_memory_controls(self):
        ins = mod.decode(Img([0x48, 0x8d, 0x05, 0, 0, 0, 0]), 0x400000)
        self.assertEqual(ins.op, "lea")
        ins = mod.decode(Img([0x48, 0x8d, 0x00]), 0x400000)
        self.assertEqual(ins.op, "lea")

if __name__ == "__main__": unittest.main()
