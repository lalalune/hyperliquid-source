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
    def test_vpmaskmovd_store_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\x6d\x8e\xc1"))
        m.ymm = [0] * 16
        m.ymm[0] = 0x1200000011000000100000000f0000000e0000000d0000000c0000000b
        m.ymm[2] = 0xffffffff00000000ffffffff0000000000000000ffffffff00000000ffffffff
        m.ymm[1] = 0x6300000063000000630000006300000063000000630000006300000063
        m.step(0x1000)
        self.assertEqual(m.ymm[1], 0x12000000630000001000000063000000630000000d000000630000000b)

if __name__ == "__main__":
    unittest.main()
