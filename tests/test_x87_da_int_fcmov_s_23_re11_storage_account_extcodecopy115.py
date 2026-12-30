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
    def test_x87_da_fiadd_mem(self):
        m = target.Machine(FakeImage(b"\xda\x04\x24"))
        m.x87 = [2.0]
        m.store(m.regs[4], 4, 3)
        m.step(0x1000)
        self.assertEqual(m.x87, [5.0])
    def test_x87_da_fcmovb_taken(self):
        m = target.Machine(FakeImage(b"\xda\xc1"))
        m.x87 = [1.0, 7.0]
        m.cf = True
        m.step(0x1000)
        self.assertEqual(m.x87, [1.0, 1.0])

if __name__ == "__main__":
    unittest.main()
