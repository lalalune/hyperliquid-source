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
    def test_vpshufbitqmb_xmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\x6d\x08\x8f\xc1"))
        m.xmm[2] = 0xfedcba98765432100123456789abcdef
        m.xmm[1] = 0x643e201f100f03027f41403f08070100
        m.step(0x1000)
        self.assertEqual(m.k[0], 0xc06f)

if __name__ == "__main__":
    unittest.main()
