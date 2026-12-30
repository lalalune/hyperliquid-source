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
    def test_vbroadcasti128_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe3\x05\x5a\xc1"))
        m.ymm = [0] * 16
        m.xmm[1] = 0x80000000000000007
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x8000000000000000700000000000000080000000000000007)

if __name__ == "__main__":
    unittest.main()
