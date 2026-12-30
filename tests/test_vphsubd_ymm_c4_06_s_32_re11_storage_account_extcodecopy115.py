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
    def test_vphsubd_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\x6d\x06\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x400000003000000020000000100000007fffffffb7735940077359400
        m.ymm[1] = 0x50000000600000007000000087735940077359400fffffff60000000a
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x100000001ffffffffffffffff0000000000000014fffffff400000000)

if __name__ == "__main__":
    unittest.main()
