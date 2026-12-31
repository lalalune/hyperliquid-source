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
    def test_vpermps_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\x6d\x48\x16\xc1"))
        m.zmm = [0] * 16
        m.zmm[2] = 0xb0000000c0000000a0000000d000000090000000e000000080000000f0000000300000004000000010000000600000002000000050000000000000007
        m.zmm[1] = 0xfffffffe00000002fffffffd000000000000000500000001ffffffff00000000fffffffe00000002fffffffd000000000000000500000001ffffffff
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0xfffffffd000000050000000200000001fffffffeffffffff0000000000000000fffffffd00000001fffffffe0000000500000002ffffffff00000000)

if __name__ == "__main__":
    unittest.main()
