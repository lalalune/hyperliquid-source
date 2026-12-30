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
    def test_phaddw_pairs(self):
        m = target.Machine(FakeImage(b"\x66\x0f\x38\x01\xc1"))
        m.xmm[0] = 1 | (2 << 16) | (3 << 32) | (4 << 48)
        m.xmm[1] = 5 | (6 << 16)
        m.step(0x1000)
        self.assertEqual(m.xmm[0] & 0xFFFFFFFFFFFFFFFF, 3 | (7 << 16))
        self.assertEqual((m.xmm[0] >> 64) & 0xFFFF, 11)

if __name__ == "__main__":
    unittest.main()
