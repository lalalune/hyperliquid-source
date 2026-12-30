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
    def test_cmpxchg_equal_stores_src(self):
        m, _ = run(b"\x0f\xb1\xd9", {0: 5, 1: 5, 3: 9})
        self.assertEqual(m.regs[1], 9)
        self.assertTrue(m.zf)
    def test_cmpxchg_unequal_loads_accumulator(self):
        m, _ = run(b"\x0f\xb1\xd9", {0: 5, 1: 7, 3: 9})
        self.assertEqual(m.regs[0], 7)
        self.assertEqual(m.regs[1], 7)
        self.assertFalse(m.zf)
    def test_cmpxchg_byte(self):
        m, _ = run(b"\x0f\xb0\xd9", {0: 5, 1: 5, 3: 9})
        self.assertEqual(m.regs[1] & 0xFF, 9)
        self.assertTrue(m.zf)

if __name__ == "__main__":
    unittest.main()
