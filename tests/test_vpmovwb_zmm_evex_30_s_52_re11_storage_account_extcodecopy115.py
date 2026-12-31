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
    def test_vpmovwb_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\x7e\x48\x30\xc1"))
        m.zmm = [0] * 16
        m.zmm[1] = 0xff0012340fff1000abcd00ffff0012340fff1000abcd00ffff0012340fff1000abcd00ffff0012340fff1000abcd00ffff0012340fff1000abcd00ffff001234
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x34ff00cdff0034ff00cdff0034ff00cdff0034ff00cdff0034ff00cdff0034)

if __name__ == "__main__":
    unittest.main()
