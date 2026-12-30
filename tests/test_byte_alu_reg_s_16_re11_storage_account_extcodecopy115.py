import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re11_storage_account_extcodecopy115 as target  # noqa: E402

class FakeImage:
    relative = {}
    def __init__(self, code):
        self._code = code
    def code(self, va, n):
        return (self._code + b"\x90" * n)[:n]
    def section_of(self, at):
        return (None, None)
    def read(self, at, size):
        return bytes(size)

def run(code, regs, cf=False):
    m = target.Machine(FakeImage(code))
    for i, v in regs.items():
        m.regs[i] = v
    m.cf = cf
    return m, m.step(0x1000)

class ThemeTests(unittest.TestCase):
    def test_add_bl_al(self):
        m, _ = run(b"\x02\xd8", {0: 0x22, 3: 0x10})
        self.assertEqual(m.regs[3] & 0xFF, 0x32)
    def test_sub_bl_al(self):
        m, _ = run(b"\x2a\xd8", {0: 0x10, 3: 0x30})
        self.assertEqual(m.regs[3] & 0xFF, 0x20)
    def test_cmp_bl_al_keeps_operand(self):
        m, _ = run(b"\x3a\xd8", {0: 0x10, 3: 0x10})
        self.assertEqual(m.regs[3] & 0xFF, 0x10)
        self.assertTrue(m.zf)

if __name__ == "__main__":
    unittest.main()
