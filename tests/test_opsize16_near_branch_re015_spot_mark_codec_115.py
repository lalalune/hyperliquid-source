import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re015_spot_mark_codec_115 as mod
class Img:
    def __init__(self, code):
        self.code = bytes(code) + bytes(16); self.cache = {}
    def read(self, va, n): return self.code[va - 0x400000:va - 0x400000 + n]
class T(unittest.TestCase):
    def test_opsize16_near_branch_refused(self):
        for code in ([0x66, 0xe8, 1, 0, 0, 0], [0x66, 0xe9, 1, 0, 0, 0],
                     [0x66, 0x0f, 0x84, 1, 0, 0, 0]):
            with self.assertRaises(mod.Reject):
                mod.decode(Img(code), 0x400000)
    def test_rel32_controls(self):
        ins = mod.decode(Img([0xe8, 1, 0, 0, 0]), 0x400000)
        self.assertEqual((ins.op, ins.length, ins.target), ("call", 5, 0x400006))
        ins = mod.decode(Img([0x0f, 0x84, 1, 0, 0, 0]), 0x400000)
        self.assertEqual((ins.op, ins.length, ins.target), ("je", 6, 0x400007))
        # 66h + REX.W is the 64-bit rel32 form again.
        ins = mod.decode(Img([0x66, 0x48, 0xe8, 1, 0, 0, 0]), 0x400000)
        self.assertEqual((ins.op, ins.length, ins.target), ("call", 7, 0x400008))

if __name__ == "__main__": unittest.main()
