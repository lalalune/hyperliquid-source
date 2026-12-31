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
    def test_vdivps_xmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf1\x6c\x08\x5e\xc1"))
        m.xmm[2] = 0x42c8000041000000c01000003fc00000
        m.xmm[1] = 0x40800000400000003fa000003f000000
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0x41c8000040800000bfe6666640400000)

if __name__ == "__main__":
    unittest.main()
