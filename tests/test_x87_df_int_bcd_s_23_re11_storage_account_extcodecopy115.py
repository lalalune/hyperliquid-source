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
    def test_x87_df_fild_mem64(self):
        m = target.Machine(FakeImage(b"\xdf\x2c\x24"))
        m.x87 = []
        m.store(m.regs[4], 8, 42)
        m.step(0x1000)
        self.assertEqual(m.x87, [42.0])
    def test_x87_df_fucomip_equal(self):
        m = target.Machine(FakeImage(b"\xdf\xe9"))
        m.x87 = [5.0, 5.0]
        m.step(0x1000)
        self.assertTrue(m.zf)
        self.assertEqual(m.x87, [5.0])

if __name__ == "__main__":
    unittest.main()
