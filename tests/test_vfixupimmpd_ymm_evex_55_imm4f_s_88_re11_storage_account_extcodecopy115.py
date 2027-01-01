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
    def test_vfixupimmpd_ymm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf3\xf5\x28\x55\xc2\x4f"))
        m.ymm = [0] * 16
        m.ymm[0] = 0x402a000000000000402800000000000040260000000000004024000000000000
        m.ymm[1] = 0x3ff000000000000080000000000000007ff00000000000017ff8123456789abc
        m.ymm[2] = 0xfedcba98000000007654321000000000fedcba980000000076543210
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x3fe0000000000000fff8000000000000bff00000000000004024000000000000)

if __name__ == "__main__":
    unittest.main()
