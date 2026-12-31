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
    def test_vpmovsqd_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\x7e\x48\x25\xc1"))
        m.zmm = [0] * 16
        m.zmm[1] = 0x2540be4000000000080000000000000007fffffff0000000000000000ffffffffffffffffffffffff80000000ffffffff7ffffffffffffffdabf41c00
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0x7fffffff7fffffff7fffffff00000000ffffffff800000008000000080000000)

if __name__ == "__main__":
    unittest.main()
