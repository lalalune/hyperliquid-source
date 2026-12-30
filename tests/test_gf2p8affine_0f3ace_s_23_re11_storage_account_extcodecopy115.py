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
    def test_gf2p8affine_identity(self):
        m = target.Machine(FakeImage(b"\x66\x0f\x3a\xce\xc1\x00"))
        m.xmm[0] = 0x8040201008040201 | (0x8040201008040201 << 64)
        m.xmm[1] = 0xAB
        m.step(0x1000)
        self.assertEqual(m.xmm[0] & 0xFF, 0xAB)
    def test_gf2p8affineinv_inverts(self):
        m = target.Machine(FakeImage(b"\x66\x0f\x3a\xcf\xc1\x00"))
        m.xmm[0] = 0x8040201008040201 | (0x8040201008040201 << 64)
        m.xmm[1] = 1
        m.step(0x1000)
        self.assertEqual(m.xmm[0] & 0xFF, 1)

if __name__ == "__main__":
    unittest.main()
