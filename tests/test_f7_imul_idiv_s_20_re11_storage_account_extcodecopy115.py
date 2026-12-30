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

class ThemeTests(unittest.TestCase):
    def test_f7_imul_negative(self):
        m = target.Machine(FakeImage(b"\xf7\xe9"))
        m.regs[0] = 0xFFFFFFFD
        m.regs[1] = 4
        m.step(0x1000)
        self.assertEqual(m.regs[0] & 0xFFFFFFFF, 0xFFFFFFF4)
        self.assertEqual(m.regs[2] & 0xFFFFFFFF, 0xFFFFFFFF)
    def test_f7_idiv_negative(self):
        m = target.Machine(FakeImage(b"\xf7\xf9"))
        m.regs[0] = 0xFFFFFFF9
        m.regs[2] = 0xFFFFFFFF
        m.regs[1] = 2
        m.step(0x1000)
        self.assertEqual(m.regs[0] & 0xFFFFFFFF, 0xFFFFFFFD)
        self.assertEqual(m.regs[2] & 0xFFFFFFFF, 0xFFFFFFFF)

if __name__ == "__main__":
    unittest.main()
