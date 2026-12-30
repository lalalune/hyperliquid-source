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
    def test_vfnmadd213ps_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\x6d\xac\xc1"))
        m.ymm = [0] * 16
        m.ymm[0] = 0x3f80000040200000bfc00000408000003f000000c0400000400000003fc00000
        m.ymm[2] = 0x40400000c0000000400000003f000000408000003fc00000bf80000040000000
        m.ymm[1] = 0xc080000040a000003e800000bfc000003f800000c0000000404000003f000000
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x3f8000000000000040300000bf000000c040000040d00000bf800000c0600000)

if __name__ == "__main__":
    unittest.main()
