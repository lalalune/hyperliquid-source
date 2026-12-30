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
    def test_vaddsubps_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe1\x6f\xd0\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x40c00000c00000003f00000040900000bf80000040400000402000003fc00000
        m.ymm[1] = 0x404000003f800000402000003f0000003f800000400000003fc000003f000000
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x41100000c04000004040000040800000000000003f800000408000003f800000)

if __name__ == "__main__":
    unittest.main()
