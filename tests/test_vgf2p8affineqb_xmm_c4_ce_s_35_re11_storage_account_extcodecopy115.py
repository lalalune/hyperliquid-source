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
    def test_vgf2p8affineqb_xmm(self):
        m = target.Machine(FakeImage(b"\xc4\xe3\x69\xce\xc1\x5a"))
        m.xmm[2] = 0x1ee9b47f4a15e0ab76410cd7a26d3803
        m.xmm[1] = 0x123456789abcdef
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0xccc3cc55cc69cca55a6966ffaaff000f)

if __name__ == "__main__":
    unittest.main()
