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
    def test_vandnps_xmm(self):
        m = target.Machine(FakeImage(b"\xc5\xe8\x55\xc1"))
        m.xmm[2] = 0xff00ff00ff00ff00
        m.xmm[1] = 0x0f0f0f0f0f0f0f0f
        m.step(0x1000)
        self.assertEqual(m.xmm[0], ((~0xff00ff00ff00ff00) & 0x0f0f0f0f0f0f0f0f & ((1 << 128) - 1)) & ((1 << 128) - 1))

if __name__ == "__main__":
    unittest.main()
