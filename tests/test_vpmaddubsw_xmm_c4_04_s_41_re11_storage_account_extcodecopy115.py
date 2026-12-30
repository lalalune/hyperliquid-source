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
    def test_vpmaddubsw_xmm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\x69\x04\xc1"))
        m.xmm[2] = 0x61605f5e5d5c5b5a4dfe0180c80aff00
        m.xmm[1] = 0xff01ff01ffff0100fe02fd000501ff
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0xffa000010001fffffe04fe82003200ff)

if __name__ == "__main__":
    unittest.main()
