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
    def test_vpclmulqdq_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf3\x75\x48\x44\xc2\x11"))
        m.zmm = [0] * 16
        m.zmm[1] = 0x7766554433221100ffeeddccbbaa99880123456789abcdeffedcba98765432107766554433221100ffeeddccbbaa99880123456789abcdeffedcba9876543210
        m.zmm[2] = 0x112233445566778899aabbccddeeff1032547698badcfeefcdab896745230100112233445566778899aabbccddeeff1032547698badcfeefcdab8967452301
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0x70f08181f171010171f18080f070000120012180a180a40524052584a584a00070f08181f171010171f18080f070000120012180a180a40524052584a584a)

if __name__ == "__main__":
    unittest.main()
