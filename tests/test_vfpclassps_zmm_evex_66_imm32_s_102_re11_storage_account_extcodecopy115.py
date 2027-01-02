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
    def test_vfpclassps_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf3\x7d\x48\x66\xc2\x32"))
        m.xmm = [0] * 16
        m.xmm[2] = 0xff80000080000000000000007f800000ff80000080000000000000007f800000ff80000080000000000000007f800000ff80000080000000000000007f800000
        m.step(0x1000)
        self.assertEqual(m.k[0], 43690)

if __name__ == "__main__":
    unittest.main()
