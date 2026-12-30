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
    def test_vpmaxub_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe1\x6d\xde\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x9fa0301ff00070509fa0301ff00070509fa0301ff00070509fa0301ff000705
        m.ymm[1] = 0xfa0903ff01000507fa0903ff01000507fa0903ff01000507fa0903ff01000507
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0xfafa03ffff000707fafa03ffff000707fafa03ffff000707fafa03ffff000707)

if __name__ == "__main__":
    unittest.main()
