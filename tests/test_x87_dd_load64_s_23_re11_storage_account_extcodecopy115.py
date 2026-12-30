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
    def test_x87_dd_fld_mem64(self):
        m = target.Machine(FakeImage(b"\xdd\x04\x24"))
        m.x87 = []
        m.store(m.regs[4], 8, 0x4000000000000000)
        m.step(0x1000)
        self.assertEqual(m.x87, [2.0])
    def test_x87_dd_fucomp_pops(self):
        m = target.Machine(FakeImage(b"\xdd\xe9"))
        m.x87 = [5.0, 2.0]
        m.step(0x1000)
        self.assertEqual(m.x87, [5.0])
        self.assertEqual(m.x87_cc, (0, 0, 1))

if __name__ == "__main__":
    unittest.main()
