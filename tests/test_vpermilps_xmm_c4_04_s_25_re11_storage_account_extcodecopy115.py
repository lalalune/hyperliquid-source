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
    def test_vpermilps_xmm(self):
        m = target.Machine(FakeImage(b"\xc4\xe3\x79\x04\xc1\x1b"))
        m.xmm[1] = 0x44444444333333332222222211111111
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0x11111111222222223333333344444444)

if __name__ == "__main__":
    unittest.main()
