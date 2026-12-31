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
    def test_vpermt2pd_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\xed\x48\x7f\xc1"))
        m.zmm = [0] * 16
        m.zmm[0] = 0x174876e8000000000000000000fffffffe5ec47a000000000000000005000000174876e8000000000000000000fffffffe5ec47a000000000000000005
        m.zmm[2] = 0xf00000000000000060000000000000009000000000000000c0000000000000001000000000000000200000000000000000000000000000003
        m.zmm[1] = 0x50000000000000001ffffffffffffffff000000000000000000000000000000050000000000000001ffffffffffffffff
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0x1fffffffffffffffffffffffe5ec47a0000000000000000000000000000000005000000174876e800)

if __name__ == "__main__":
    unittest.main()
