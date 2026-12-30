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
    def test_vpshufb_xmm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\xe9\x00\xc1"))
        m.xmm[2] = 0x1f1e1d1c1b1a19181716151413121110
        m.xmm[1] = 0x808080808080808008090a0b0c0d0e0f
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0x18191a1b1c1d1e1f)

if __name__ == "__main__":
    unittest.main()
