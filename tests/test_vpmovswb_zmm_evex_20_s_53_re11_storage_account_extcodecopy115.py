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
    def test_vpmovswb_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\x7e\x48\x20\xc1"))
        m.zmm = [0] * 16
        m.zmm[1] = 0x80007f00010000ffffff80ff7ffc18002a80007fff03e80080007f00010000ffffff80ff7ffc18002a80007fff03e80080007f00010000ffffff80ff7ffc18
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0x7f7f0100ff8080802a807f7f7f7f0100ff8080802a807f7f7f7f0100ff808080)

if __name__ == "__main__":
    unittest.main()
