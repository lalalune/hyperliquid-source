import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re21_payer_schedule115 as mod
def dec(code):
    return mod.decode(bytes(code) + bytes(16), 0x400000)
class T(unittest.TestCase):
    def test_opsize16_near_branch_refused(self):
        for code in ([0x66, 0xe8, 1, 0, 0, 0], [0x66, 0xe9, 1, 0, 0, 0],
                     [0x66, 0x0f, 0x84, 1, 0, 0, 0]):
            with self.assertRaises(mod.ToolError):
                dec(code)
    def test_rel32_controls(self):
        form = dec([0xe8, 1, 0, 0, 0])
        self.assertEqual((form["len"], form["target"]), (5, 0x400006))
        form = dec([0x0f, 0x84, 1, 0, 0, 0])
        self.assertEqual((form["len"], form["target"]), (6, 0x400007))
        # 66h + REX.W is the 64-bit rel32 form again.
        form = dec([0x66, 0x48, 0xe8, 1, 0, 0, 0])
        self.assertEqual((form["len"], form["target"]), (7, 0x400008))

if __name__ == "__main__": unittest.main()
