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
    def test_vpmovzxwd_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\x05\x33\xc1"))
        m.ymm = [0] * 16
        m.ymm[1] = 0x80800909c8c80303ffff0000fafa0505
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x8080000009090000c8c8000003030000ffff000000000000fafa00000505)

if __name__ == "__main__":
    unittest.main()
