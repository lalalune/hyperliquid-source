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
    def test_vhsubps_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe1\x6f\x7d\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x40c00000c00000003f00000040900000bf80000040400000402000003fc00000
        m.ymm[1] = 0xc0e0000040e00000404000003f80000040a00000c0a0000041a0000041200000
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x41600000c0000000c100000040800000c1200000c120000040800000bf800000)

if __name__ == "__main__":
    unittest.main()
