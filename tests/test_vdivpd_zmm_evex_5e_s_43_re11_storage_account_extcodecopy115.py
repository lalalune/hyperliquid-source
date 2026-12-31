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
    def test_vdivpd_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf1\xed\x48\x5e\xc1"))
        m.zmm = [0] * 16
        m.zmm[2] = 0x40590000000000004020000000000000c0020000000000003ff800000000000040590000000000004020000000000000c0020000000000003ff8000000000000
        m.zmm[1] = 0x401000000000000040000000000000003ff40000000000003fe0000000000000401000000000000040000000000000003ff40000000000003fe0000000000000
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0x40390000000000004010000000000000bffccccccccccccd400800000000000040390000000000004010000000000000bffccccccccccccd4008000000000000)

if __name__ == "__main__":
    unittest.main()
