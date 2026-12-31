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
    def test_vpmovqd_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\x7e\x48\x35\xc1"))
        m.zmm = [0] * 16
        m.zmm[1] = 0x55555555555555558000000000000001fedcba98765432100123456789abcdef55555555555555558000000000000001fedcba98765432100123456789abcdef
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x55555555000000017654321089abcdef55555555000000017654321089abcdef)

if __name__ == "__main__":
    unittest.main()
