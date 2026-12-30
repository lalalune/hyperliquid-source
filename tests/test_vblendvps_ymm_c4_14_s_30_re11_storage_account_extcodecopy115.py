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
    def test_vblendvps_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\x6d\x14\xc1\x30"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x800000007000000060000000500000004000000030000000200000001
        m.ymm[1] = 0x6c0000006b0000006a0000006900000068000000670000006600000065
        m.ymm[3] = 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff00000000
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x6c000000070000006a0000000500000068000000030000006600000001)

if __name__ == "__main__":
    unittest.main()
