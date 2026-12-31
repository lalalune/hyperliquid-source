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
    def test_vpmadd52luq_ymm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\xf5\x28\xb4\xc2"))
        m.ymm = [0] * 16
        m.ymm[0] = 0x1111111111111111111111111111111111111111111111111111111111111111
        m.ymm[1] = 0x7766554433221100ffeeddccbbaa99880123456789abcdeffedcba9876543210
        m.ymm[2] = 0x112233445566778899aabbccddeeff1032547698badcfeefcdab8967452301
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x111149f80dacf8111118c16f85246f89111e495ed626c8331113e33cf88d7321)

if __name__ == "__main__":
    unittest.main()
