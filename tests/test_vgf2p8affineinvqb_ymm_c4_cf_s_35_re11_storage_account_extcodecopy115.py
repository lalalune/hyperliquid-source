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
    def test_vgf2p8affineinvqb_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe3\x6d\xcf\xc1\x5a"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x6e3904cf9a6530fbc6915c27f2bd88531ee9b47f4a15e0ab76410cd7a26d3803
        m.ymm[1] = 0xfedcba987654321000000000000000000123456789abcdef
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0xf0cc33c33cc33ccc330f66a53cf0960f0099000f69cc69ffffa5aa330fa55ac3)

if __name__ == "__main__":
    unittest.main()
