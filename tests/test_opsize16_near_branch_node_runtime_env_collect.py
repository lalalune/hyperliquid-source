import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node_runtime_env_collect as mod
class Img:
    def __init__(self, code):
        self.code = bytes(code) + bytes(16)
    def read(self, va, n):
        return self.code[va - 0x400000:va - 0x400000 + n]
def dec(code):
    return mod.decode(Img(code), 0x400000)
class T(unittest.TestCase):
    def test_opsize16_near_branch_refused(self):
        for code in ([0x66, 0xe8, 1, 0, 0, 0], [0x66, 0xe9, 1, 0, 0, 0],
                     [0x66, 0x0f, 0x84, 1, 0, 0, 0]):
            with self.assertRaises(mod.EmuError):
                dec(code)
    def test_rel32_controls(self):
        self.assertEqual(dec([0xe8, 1, 0, 0, 0]).n, 5)
        self.assertEqual(dec([0x0f, 0x84, 1, 0, 0, 0]).n, 6)
        # 66h + REX.W is the 64-bit rel32 form again.
        self.assertEqual(dec([0x66, 0x48, 0xe8, 1, 0, 0, 0]).n, 7)

if __name__ == "__main__": unittest.main()
