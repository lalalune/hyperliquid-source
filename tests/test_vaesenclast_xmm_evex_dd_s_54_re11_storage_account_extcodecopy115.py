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
    def test_vaesenclast_xmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\x75\x08\xdd\xc2"))
        m.xmm = [0] * 16
        m.xmm[1] = 0x123456789abcdeffedcba9876543210
        m.xmm[2] = 0x1032547698badcfeefcdab8967452301
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0xb7b477f3239ab221d7eb16cf1b27d7cb)

if __name__ == "__main__":
    unittest.main()
