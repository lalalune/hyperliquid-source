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
    def test_vpmaddubsw_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\x6d\x04\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x281e140aff0064c8281e140aff0064c8281e140aff0064c8281e140aff0064c8
        m.ymm[1] = 0xfe02fb05ce329c64fe02fb05ce329c64fe02fb05ce329c64fe02fb05ce329c64
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0xffecffcece322710ffecffcece322710ffecffcece322710ffecffcece322710)

if __name__ == "__main__":
    unittest.main()
