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
    def test_vrangepd_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf3\xf5\x48\x50\xc2\x02"))
        m.zmm = [0] * 16
        m.zmm[1] = 0xc01000000000000040080000000000003fd0000000000000bfd00000000000004008000000000000c0000000000000003ff00000000000004000000000000000
        m.zmm[2] = 0xc00d99999999999a400d99999999999abfe00000000000003fe0000000000000c004000000000000bff800000000000040040000000000003ff8000000000000
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0xc00d99999999999a40080000000000003fd0000000000000bfd00000000000004004000000000000bff80000000000003ff00000000000003ff8000000000000)

if __name__ == "__main__":
    unittest.main()
