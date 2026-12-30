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
    def test_sha1msg1_xors(self):
        m = target.Machine(FakeImage(b"\x0f\x38\xc9\xc1"))
        m.xmm[0] = 1 | (2 << 32) | (4 << 64) | (8 << 96)
        m.xmm[1] = 16 | (32 << 32) | (64 << 64) | (128 << 96)
        m.step(0x1000)
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 1 ^ 64)
        self.assertEqual((m.xmm[0] >> 96) & 0xFFFFFFFF, 8 ^ 2)
    def test_sha1msg2_rol1(self):
        m = target.Machine(FakeImage(b"\x0f\x38\xca\xc1"))
        m.xmm[0] = 0
        m.xmm[1] = 0
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0)

if __name__ == "__main__":
    unittest.main()
