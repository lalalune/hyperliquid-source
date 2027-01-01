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
    def test_vfixupimmpd_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf3\xf5\x48\x55\xc2\xc5"))
        m.zmm = [0] * 16
        m.zmm[0] = 0x40310000000000004030000000000000402e000000000000402c000000000000402a000000000000402800000000000040260000000000004024000000000000
        m.zmm[1] = 0x3ff8123456789abcbff8123456789abc7ff0000000000000fff00000000000003ff000000000000080000000000000007ff00000000000017ff8123456789abc
        m.zmm[2] = 0xfedcba98000000007654321000000000fedcba98000000007654321000000000fedcba98000000007654321000000000fedcba980000000076543210
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0xffeffffffffffffffff00000000000003ff921fb54442d18fff00000000000003fe0000000000000fff8000000000000bff00000000000004024000000000000)

if __name__ == "__main__":
    unittest.main()
