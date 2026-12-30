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
    def test_vaesenclast_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\x6d\xdd\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100
        m.ymm[1] = 0x3f3e3d3c3b3a393837363534333231302f2e2d2c2b2a29282726252423222120
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x9079bfa0cbf39d954a44e1cef39068fa044151d2ee5dfe185c8d24d655454a43)

if __name__ == "__main__":
    unittest.main()
