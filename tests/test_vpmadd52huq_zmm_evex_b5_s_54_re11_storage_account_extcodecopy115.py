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
    def test_vpmadd52huq_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\xf5\x48\xb5\xc2"))
        m.zmm = [0] * 16
        m.zmm[0] = 0x11111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111
        m.zmm[1] = 0x7766554433221100ffeeddccbbaa99880123456789abcdeffedcba98765432107766554433221100ffeeddccbbaa99880123456789abcdeffedcba9876543210
        m.zmm[2] = 0x112233445566778899aabbccddeeff1032547698badcfeefcdab896745230100112233445566778899aabbccddeeff1032547698badcfeefcdab8967452301
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0x111183eed0056ce4111a0c77588df56b11118b02a0ee73b8111bf1247e87c8ca111183eed0056ce4111a0c77588df56b11118b02a0ee73b8111bf1247e87c8ca)

if __name__ == "__main__":
    unittest.main()
