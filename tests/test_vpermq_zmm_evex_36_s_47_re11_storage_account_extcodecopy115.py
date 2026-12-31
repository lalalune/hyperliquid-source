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
    def test_vpermq_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\xed\x48\x36\xc1"))
        m.zmm = [0] * 16
        m.zmm[2] = 0x50000000000000006000000000000000400000000000000070000000000000001000000000000000200000000000000000000000000000003
        m.zmm[1] = 0x50000000000000001ffffffffffffffff000000000000000000000000000000050000000000000001ffffffffffffffff
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0x10000000000000005ffffffffffffffff000000000000000000000000000000010000000000000005ffffffffffffffff0000000000000000)

if __name__ == "__main__":
    unittest.main()
