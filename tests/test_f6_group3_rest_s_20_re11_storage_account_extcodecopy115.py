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
    def test_f6_not_neg_byte(self):
        m = target.Machine(FakeImage(b"\xf6\xd1"))
        m.regs[1] = 0x0F
        m.step(0x1000)
        self.assertEqual(m.regs[1] & 0xFF, 0xF0)
    def test_f6_mul_div_byte(self):
        m = target.Machine(FakeImage(b"\xf6\xe1"))
        m.regs[0] = 16
        m.regs[1] = 16
        m.step(0x1000)
        self.assertEqual(m.regs[0] & 0xFFFF, 256)
        self.assertTrue(m.cf)
    def test_f6_idiv_byte(self):
        m = target.Machine(FakeImage(b"\xf6\xf9"))
        m.regs[0] = 0xFFF9
        m.regs[1] = 2
        m.step(0x1000)
        self.assertEqual(m.regs[0] & 0xFF, 0xFD)
        self.assertEqual((m.regs[0] >> 8) & 0xFF, 0xFF)

if __name__ == "__main__":
    unittest.main()
