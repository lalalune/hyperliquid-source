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
    def test_vpsubd_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe1\xed\xfa\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x3900000038000000370000003600000035000000340000003300000032
        m.ymm[1] = 0x800000007000000060000000500000004000000030000000200000001
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x3100000031000000310000003100000031000000310000003100000031)

if __name__ == "__main__":
    unittest.main()
