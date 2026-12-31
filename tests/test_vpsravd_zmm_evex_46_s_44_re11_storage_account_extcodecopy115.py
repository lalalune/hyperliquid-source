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
    def test_vpsravd_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\x6d\x48\x46\xc1"))
        m.zmm = [0] * 16
        m.zmm[2] = 0x1a4ffffffff00000001fffe7960000186a000000000fffeee9000000005000001a4ffffffff00000001fffe7960000186a000000000fffeee9000000005
        m.zmm[1] = 0x100000000700000021000000200000001f000000050000000100000000000000100000000700000021000000200000001f000000050000000100000000
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0xffffffff00000000ffffffff0000000000000000ffff77480000000500000000ffffffff00000000ffffffff0000000000000000ffff774800000005)

if __name__ == "__main__":
    unittest.main()
