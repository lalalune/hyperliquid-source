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
    def test_vpsllw_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe1\x6d\xf1\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x5fc193039ffff0007ff9c0020fff00005fc193039ffff0007ff9c0020fff0
        m.ymm[1] = 0x3
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x28e0c881c8fff80038fce00100ff800028e0c881c8fff80038fce00100ff80)

if __name__ == "__main__":
    unittest.main()
