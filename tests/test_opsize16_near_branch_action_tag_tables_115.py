import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_tag_tables_115 as mod
class Img:
    def __init__(self, code):
        self.code = bytes(code) + bytes(16)
    def read(self, va, n):
        return self.code[va - 0x400000:va - 0x400000 + n]
class StubMem:
    def __init__(self, code):
        self.image = Img(code)
    def _find(self, va, n):
        return (None,)
    def u(self, va, n):
        return 0
    def w(self, va, n, val):
        pass
def step(code):
    m = mod.Emu(StubMem(code))
    m.rip = 0x400000
    m.step()
    return m
class T(unittest.TestCase):
    def test_opsize16_near_branch_refused(self):
        for code in ([0x66, 0xe8, 1, 0, 0, 0], [0x66, 0xe9, 1, 0, 0, 0]):
            with self.assertRaises(mod.Fault):
                step(code)
    def test_rel32_controls(self):
        m = step([0xe8, 1, 0, 0, 0])
        self.assertEqual((m.rip, m.calls[0][1]), (0x400005, 0x400006))
        m = step([0xe9, 1, 0, 0, 0])
        self.assertEqual(m.rip, 0x400006)
        # 66h + REX.W is the 64-bit rel32 form again.
        m = step([0x66, 0x48, 0xe8, 1, 0, 0, 0])
        self.assertEqual((m.rip, m.calls[0][1]), (0x400007, 0x400008))

if __name__ == "__main__": unittest.main()
