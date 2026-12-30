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
    def test_vpmaddwd_xmm(self):
        m = target.Machine(FakeImage(b"\xc5\xe9\xf5\xc1"))
        m.xmm[2] = 0x40003000400030004000300040003
        m.xmm[1] = 0x60005000600050006000500060005
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0x27000000270000002700000027)

if __name__ == "__main__":
    unittest.main()
