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
    def test_x87_d9_fld1(self):
        m = target.Machine(FakeImage(b"\xd9\xe8"))
        m.x87 = []
        m.step(0x1000)
        self.assertEqual(m.x87, [1.0])
    def test_x87_d9_fsqrt(self):
        m = target.Machine(FakeImage(b"\xd9\xfa"))
        m.x87 = [9.0]
        m.step(0x1000)
        self.assertEqual(m.x87, [3.0])
    def test_x87_d9_fld_mem(self):
        m = target.Machine(FakeImage(b"\xd9\x04\x24"))
        m.x87 = []
        m.store(m.regs[4], 4, 0x40000000)
        m.step(0x1000)
        self.assertEqual(m.x87, [2.0])

if __name__ == "__main__":
    unittest.main()
