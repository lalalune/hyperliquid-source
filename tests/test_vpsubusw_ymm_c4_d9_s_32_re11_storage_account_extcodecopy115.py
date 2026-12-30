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
    def test_vpsubusw_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe1\x6d\xd9\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x900070000fffe000300050000ffff000900070000fffe000300050000ffff
        m.ymm[1] = 0x50009000000070000ffff0003000500050009000000070000ffff00030005
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x400000000fff7000300000000fffa000400000000fff7000300000000fffa)

if __name__ == "__main__":
    unittest.main()
