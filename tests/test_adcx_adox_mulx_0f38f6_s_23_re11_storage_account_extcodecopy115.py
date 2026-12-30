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
    def test_adcx_adds_carry(self):
        m = target.Machine(FakeImage(b"\x66\x0f\x38\xf6\xc1"))
        m.regs[0] = 5
        m.regs[1] = 7
        m.cf = True
        m.step(0x1000)
        self.assertEqual(m.regs[0] & 0xFFFFFFFF, 13)
        self.assertFalse(m.cf)
    def test_mulx_unsigned(self):
        m = target.Machine(FakeImage(b"\xf2\x0f\x38\xf6\xc1"))
        m.regs[2] = 6
        m.regs[1] = 7
        m.step(0x1000)
        self.assertEqual(m.regs[0] & 0xFFFFFFFF, 42)
        self.assertEqual(m.regs[2] & 0xFFFFFFFF, 0)

if __name__ == "__main__":
    unittest.main()
