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
    def test_vscalefpd_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\xed\x48\x2c\xc1"))
        m.zmm = [0] * 16
        m.zmm[2] = 0x40590000000000000000000000000000c0020000000000003ff800000000000040590000000000000000000000000000c0020000000000003ff8000000000000
        m.zmm[1] = 0x4014000000000000bffe6666666666663ffe66666666666600000000000000004014000000000000bffe6666666666663ffe666666666666
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0x40590000000000000000000000000000bfe2000000000000400800000000000040590000000000000000000000000000bfe20000000000004008000000000000)

if __name__ == "__main__":
    unittest.main()
