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
    def test_vplzcntd_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\x7d\x48\x44\xc1"))
        m.zmm = [0] * 16
        m.zmm[1] = 0x400000000000000700010000ffffffff00f00000800000000000000100000000400000000000000700010000ffffffff00f00000800000000000000100000000
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0x10000001d0000000f0000000000000008000000000000001f00000020000000010000001d0000000f0000000000000008000000000000001f00000020)

if __name__ == "__main__":
    unittest.main()
