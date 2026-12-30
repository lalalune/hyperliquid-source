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
    def test_vpsubb_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe1\xed\xf8\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x51504f4e4d4c4b4a494847464544434241403f3e3d3c3b3a3938373635343332
        m.ymm[1] = 0x201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x3131313131313131313131313131313131313131313131313131313131313131)

if __name__ == "__main__":
    unittest.main()
