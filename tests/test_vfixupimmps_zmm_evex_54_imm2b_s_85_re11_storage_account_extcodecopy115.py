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
    def test_vfixupimmps_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf3\x75\x48\x54\xc2\x2b"))
        m.zmm = [0] * 16
        m.zmm[0] = 0x41c8000041c0000041b8000041b0000041a8000041a0000041980000419000004188000041800000417000004160000041500000414000004130000041200000
        m.zmm[1] = 0xffa12345ffc12345bf8000007f7fffffff7fffff800116c2000116c23f80000041234567c12345677f800000ff80000080000000000000007f8000017fc12345
        m.zmm[2] = 0xfedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0xbf80000041c000007f7fffff800000007f7fffffff800000ff7fffffffc00000ff7fffffff8000003fc90fdbff8000003f8000007fc00000bf80000041200000)

if __name__ == "__main__":
    unittest.main()
