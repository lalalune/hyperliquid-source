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
    def test_xadd_ecx_ebx(self):
        m, _ = run(b"\x0f\xc1\xd9", {1: 5, 3: 9})
        self.assertEqual(m.regs[1], 14)
        self.assertEqual(m.regs[3], 5)
    def test_xadd_cl_bl(self):
        m, _ = run(b"\x0f\xc0\xd9", {1: 0xF0, 3: 0x20})
        self.assertEqual(m.regs[1] & 0xFF, 0x10)
        self.assertEqual(m.regs[3] & 0xFF, 0xF0)
        self.assertTrue(m.cf)

if __name__ == "__main__":
    unittest.main()
