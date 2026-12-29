import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_blst_modarith_exec as mod
def dec(code):
    va = 0x400000
    cpu = mod.Cpu(None, patches={va + i: b for i, b in enumerate(code)})
    return cpu.decode(va)
class T(unittest.TestCase):
    def test_opsize16_near_branch_refused(self):
        for code in ([0x66, 0xe8, 1, 0, 0, 0], [0x66, 0xe9, 1, 0, 0, 0],
                     [0x66, 0x0f, 0x84, 1, 0, 0, 0]):
            with self.assertRaises(mod.Fault):
                dec(code)
    def test_rel32_controls(self):
        self.assertEqual(dec([0xe8, 1, 0, 0, 0]), (5, "call", (0x400006,)))
        self.assertEqual(dec([0x0f, 0x84, 1, 0, 0, 0]), (6, "jcc", (4, 0x400007)))
        # 66h + REX.W is the 64-bit rel32 form again.
        self.assertEqual(dec([0x66, 0x48, 0xe8, 1, 0, 0, 0]), (7, "call", (0x400008,)))

if __name__ == "__main__": unittest.main()
