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
    def test_mov_cr0_roundtrip(self):
        m = target.Machine(FakeImage(b"\x0f\x22\xc1"))
        m.regs[1] = 0x80000001
        m.step(0x1000)
        self.assertEqual(m.crs[0], 0x80000001)

if __name__ == "__main__":
    unittest.main()
