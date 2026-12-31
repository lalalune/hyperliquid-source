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
    def test_vpmovdw_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\x7e\x48\x33\xc1"))
        m.zmm = [0] * 16
        m.zmm[1] = 0xdeadbeef0000abcdff0000ff12345678deadbeef0000abcdff0000ff12345678deadbeef0000abcdff0000ff12345678deadbeef0000abcdff0000ff12345678
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0xbeefabcd00ff5678beefabcd00ff5678beefabcd00ff5678beefabcd00ff5678)

if __name__ == "__main__":
    unittest.main()
