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
    def test_vfnnmsub231ps_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\x6d\xbe\xc1"))
        m.ymm = [0] * 16
        m.ymm[0] = 0xbf000000404000003f800000c0000000408000003f000000bfc0000040000000
        m.ymm[2] = 0x4080000040000000c04000003f0000003fc00000c08000004000000040400000
        m.ymm[1] = 0x40000000bfc00000408000003f800000c0000000400000003f00000040800000
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0xc0f0000000000000413000003fc00000bf80000040f000003f000000c1600000)

if __name__ == "__main__":
    unittest.main()
