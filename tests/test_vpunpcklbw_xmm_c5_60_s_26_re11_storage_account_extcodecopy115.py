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
    def test_vpunpcklbw_xmm(self):
        m = target.Machine(FakeImage(b"\xc5\xe9\x60\xc1"))
        m.xmm[2] = 0x1f1e1d1c1b1a19181716151413121110
        m.xmm[1] = 0x2f2e2d2c2b2a29282726252423222120
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0x27172616251524142313221221112010)

if __name__ == "__main__":
    unittest.main()
