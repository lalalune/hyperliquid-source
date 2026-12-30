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
    def test_vpaddd_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe1\xed\xfe\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x11000000100000000f0000000e0000000d0000000c0000000b0000000a
        m.ymm[1] = 0x800000007000000060000000500000004000000030000000200000001
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x19000000170000001500000013000000110000000f0000000d0000000b)

if __name__ == "__main__":
    unittest.main()
