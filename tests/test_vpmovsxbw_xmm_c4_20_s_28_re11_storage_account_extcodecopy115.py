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
    def test_vpmovsxbw_xmm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\xf9\x20\xc1"))
        m.xmm[1] = 0x2e272019120b04fb
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0x2e0027002000190012000b0004fffb)

if __name__ == "__main__":
    unittest.main()
