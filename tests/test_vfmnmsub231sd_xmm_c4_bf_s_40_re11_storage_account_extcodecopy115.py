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
    def test_vfmnmsub231sd_xmm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\xe9\xbf\xc1"))
        m.xmm[0] = 0x11223344556677884000000000000000
        m.xmm[2] = 0x4008000000000000
        m.xmm[1] = 0x4010000000000000
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0x1122334455667788c02c000000000000)

if __name__ == "__main__":
    unittest.main()
