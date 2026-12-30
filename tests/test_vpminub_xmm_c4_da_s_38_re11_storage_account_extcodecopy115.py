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
    def test_vpminub_xmm(self):
        m = target.Machine(FakeImage(b"\xc4\xe1\x69\xda\xc1"))
        m.xmm[0] = 0x0
        m.xmm[2] = 0x100f0e0d0c0b0a090807060504030201
        m.xmm[1] = 0x102030405060708090a0b0c0d0e0f10
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0x1020304050607080807060504030201)

if __name__ == "__main__":
    unittest.main()
