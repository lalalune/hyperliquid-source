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
    def test_vsubpd_ymm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf1\xed\x28\x5c\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x40590000000000000000000000000000c0020000000000003ff8000000000000
        m.ymm[1] = 0x40140000000000003ff40000000000003fe0000000000000
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x4059000000000000c014000000000000c00c0000000000003ff0000000000000)

if __name__ == "__main__":
    unittest.main()
