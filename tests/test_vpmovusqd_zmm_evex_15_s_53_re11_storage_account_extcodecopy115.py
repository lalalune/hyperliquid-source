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
    def test_vpmovusqd_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\x7e\x48\x15\xc1"))
        m.zmm = [0] * 16
        m.zmm[1] = 0x80000000000000000000002affffffffffffffff00000002540be400000000010000000000000000ffffffff00000000000000010000000000000000
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0x800000000000002affffffffffffffffffffffffffffffff0000000100000000)

if __name__ == "__main__":
    unittest.main()
